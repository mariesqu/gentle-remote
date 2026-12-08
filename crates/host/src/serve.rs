//! `gentle-remote serve` core (T38a): admit paired phones through the revocation gate and
//! answer only `host.info`. The relay control loop, the CLI and the token provider are T38b.
//!
//! The gate and the live-connection registry share one mutex. Authorize plus register, and
//! applying a reload plus `close_device`, are each one critical section, and admission first
//! reloads when the registry file changed on disk, so no connection is admitted on a stale
//! registry. The registry is read and verified once per change, outside the lock, and that one
//! verified load gives both the gate's devices and the served head; the result is applied only
//! if no other reload applied meanwhile (one retry). The read is a few hundred bytes per record
//! and runs inline rather than on the blocking pool.
//!
//! Closing is runtime-independent: `close_device` cancels the connection's token, and every
//! write checks the token and enqueues the frame under the same mutex (`reply`), so on any
//! runtime no frame is enqueued for a removed device after the reload returns. At most one frame
//! enqueued before it may still be transmitted: the flush can wait on the socket, and a std
//! mutex cannot be held across that await, so transmission is not covered by the lock. The
//! socket itself is dropped when the connection task is next polled. A connection closed
//! because the same device connected again is reported as replaced, not as a refusal.
//!
//! Remaining risk: a peer that knows the relay host ID can hold a slot, unauthenticated, for
//! `ADMISSION_TIMEOUT`; the relay hides the source, so there is no per-source limit. A device
//! that reconnects evicts its own older connection, so a stale connection never locks it out.
//! The wire here is provisional (EPIC-5 owns the final schema): see `docs/PROTOCOL.md`.
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{Sink, SinkExt, Stream};
use gentle_remote_e2ee::{
    DeviceKey, Established, Kind, Opener, Sealer, Transport, host_channel, respond,
};
use gentle_remote_pairing::METHOD_HOST_INFO;
use gentle_remote_registry_writer::{HARD_MAX_FILE_LEN, Loaded, WriterError, load};
use gentle_remote_relay::HostIdentity;
use gentle_remote_revocation::{DeviceRef, RevocationGate, SessionId, SessionRegistry};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    pair_session::{recv, send},
    pair_wire::Request,
};

/// Concurrent phones, including those still in the handshake. A phone needs one connection;
/// four leaves room for a reconnect overlapping its stale connection and bounds the work an
/// unauthenticated peer can hold open.
pub const MAX_CONNECTIONS: usize = 4;
/// From the phone's hello being handed to `serve_connection` until the `authenticated` reply
/// is written: handshake, connection-key proof and reply. Short, because an unauthenticated
/// peer holds a slot for this long.
/// The phone's own dial and the relay's attach come before this clock starts.
pub const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
/// Close a connection that sends no request for this long.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Why a phone was refused. Each category is a static text; none carries peer data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Handshake,
    Malformed,
    /// A bad proof, an unknown key, a pending device and a revoked device: the gate answers
    /// all four the same way, so the host cannot tell them apart and does not say.
    NotAuthorized,
    Timeout,
    Busy,
    /// Replaced by a newer connection of the same device before admission finished.
    Replaced,
}

impl Refusal {
    pub fn category(self) -> &'static str {
        match self {
            Self::Handshake => "secure handshake rejected",
            Self::Malformed => "proof frame malformed",
            Self::NotAuthorized => "device not authorized",
            Self::Timeout => "handshake timed out",
            Self::Busy => "host busy",
            Self::Replaced => "replaced by a newer connection",
        }
    }
}

/// What the operator sees; `line` is the only text derived from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The first four groups of the approval-key fingerprint.
    Connected(String),
    Refused(Refusal),
    Disconnected(String),
    /// The same device connected again and this older connection was closed.
    Replaced(String),
    /// The first failed reload of a streak; every retry fails quietly.
    ReloadFailed,
    /// A retry succeeded after `ReloadFailed`.
    ReloadRecovered,
}

impl Event {
    pub fn line(&self) -> String {
        match self {
            Self::Connected(fingerprint) => format!("Phone connected: {fingerprint}"),
            Self::Refused(refusal) => format!("Phone refused: {}", refusal.category()),
            Self::Disconnected(fingerprint) => format!("Phone disconnected: {fingerprint}"),
            Self::Replaced(fingerprint) => {
                format!("Phone replaced by a newer connection: {fingerprint}")
            }
            Self::ReloadFailed => "Registry reload failed; all phones refused".into(),
            Self::ReloadRecovered => "Registry reload recovered".into(),
        }
    }
}

/// Why a live connection was closed from the host side.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Closed {
    /// The device left the registry (or the registry could not be verified).
    Removed,
    /// The same device connected again.
    Replaced,
}

/// A connection's cancel token and the reason it was cancelled for.
#[derive(Clone, Default)]
struct Cancel {
    token: CancellationToken,
    why: Arc<OnceLock<Closed>>,
}

impl Cancel {
    fn close(&self, why: Closed) {
        let _ = self.why.set(why);
        self.token.cancel();
    }

    fn why(&self) -> Option<Closed> {
        self.why.get().copied()
    }

    fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    async fn cancelled(&self) {
        self.token.cancelled().await;
    }
}

#[derive(Default)]
struct Live {
    by_device: BTreeMap<DeviceKey, Vec<SessionId>>,
    tokens: BTreeMap<SessionId, Cancel>,
}

impl Live {
    fn close(&mut self, device_key: DeviceKey, why: Closed) -> usize {
        let ids = self.by_device.remove(&device_key).unwrap_or_default();
        for id in &ids {
            if let Some(cancel) = self.tokens.remove(id) {
                cancel.close(why);
            }
        }
        ids.len()
    }
}

impl SessionRegistry for Live {
    fn register(&mut self, device_key: DeviceKey, session_id: SessionId) {
        self.by_device
            .entry(device_key)
            .or_default()
            .push(session_id);
    }

    fn unregister(&mut self, device_key: DeviceKey, session_id: SessionId) {
        if let Some(ids) = self.by_device.get_mut(&device_key) {
            ids.retain(|id| *id != session_id);
            if ids.is_empty() {
                self.by_device.remove(&device_key);
            }
        }
        self.tokens.remove(&session_id);
    }

    fn close_device(&mut self, device_key: DeviceKey) -> usize {
        self.close(device_key, Closed::Removed)
    }
}

#[derive(Clone)]
struct Head {
    counter: u64,
    digest: [u8; 32],
    record: Vec<u8>,
}

/// What identifies the registry file's content: inode, mtime and a digest of its bytes, so a
/// same-length, same-mtime replacement is a change too.
#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    inode: Option<u64>,
    modified: Option<SystemTime>,
    digest: Option<[u8; 32]>,
}

fn read_stamp(path: &Path) -> Stamp {
    let meta = std::fs::metadata(path).ok();
    #[cfg(unix)]
    let inode = meta.as_ref().map(std::os::unix::fs::MetadataExt::ino);
    #[cfg(not(unix))]
    let inode = None;
    // Hash the whole file, up to the loader's own size limit; a larger file is never loaded,
    // so it is never hashed (its inode and mtime still mark a change).
    let digest = meta
        .as_ref()
        .filter(|meta| meta.len() <= HARD_MAX_FILE_LEN)
        .and_then(|_| std::fs::File::open(path).ok())
        .and_then(|file| {
            let mut bytes = Vec::new();
            file.take(HARD_MAX_FILE_LEN).read_to_end(&mut bytes).ok()?;
            Some(Sha256::digest(&bytes).into())
        });
    Stamp {
        inode,
        modified: meta.and_then(|meta| meta.modified().ok()),
        digest,
    }
}

/// One verified load: the loader's result and the head `host.info` serves, derived from it.
/// A registry whose head cannot be derived is a failed load.
fn load_head(path: &Path) -> Result<(Loaded, Head), WriterError> {
    let loaded = load(path)?;
    let record = loaded
        .records
        .last()
        .ok_or(WriterError::BadList("registry has no head record"))?
        .encode()
        .to_vec();
    let head = Head {
        counter: loaded.head.counter(),
        digest: *loaded.head.digest(),
        record,
    };
    Ok((loaded, head))
}

/// What a refresh tells the operator; routine reloads and repeated failures are quiet.
enum Reload {
    Quiet,
    Failed,
    Recovered,
}

struct State {
    gate: RevocationGate,
    live: Live,
    /// The stamp of the applied load; `None` after a failed reload, so the next refresh retries.
    stamp: Option<Stamp>,
    /// Set together with the gate's devices, from the same load. `None` only while the gate
    /// denies everyone.
    head: Option<Head>,
    failed: bool,
    /// Bumped by every apply and every failed reload; see `refresh_with`.
    generation: u64,
}

pub struct Serve {
    path: PathBuf,
    host: Arc<HostIdentity>,
    state: Mutex<State>,
    slots: Arc<Semaphore>,
    next_id: AtomicU64,
    events: Box<dyn Fn(Event) + Send + Sync>,
}

/// A live connection in the registry; dropping it forgets the connection.
struct Registration<'a> {
    serve: &'a Serve,
    device: DeviceRef,
    id: SessionId,
    token: Cancel,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.serve
            .lock()
            .live
            .unregister(self.device.device_key(), self.id);
    }
}

impl Serve {
    /// Verify the whole registry chain and build the gate; no signer, no passphrase.
    pub fn open(
        registry: PathBuf,
        host: Arc<HostIdentity>,
        events: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Arc<Self>, &'static str> {
        const INVALID: &str = "could not verify approved device registry";
        let seen = read_stamp(&registry);
        let (loaded, head) = load_head(&registry).map_err(|_| INVALID)?;
        let mut gate = RevocationGate::default();
        let mut live = Live::default();
        gate.reload_from(Ok(loaded), &mut live)
            .map_err(|_| INVALID)?;
        Ok(Arc::new(Self {
            path: registry,
            host,
            state: Mutex::new(State {
                gate,
                live,
                stamp: Some(seen),
                head: Some(head),
                failed: false,
                generation: 0,
            }),
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            next_id: AtomicU64::new(1),
            events: Box::new(events),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn emit(&self, event: Event) {
        (self.events)(event);
    }

    /// The registry head counter and digest to print at start.
    pub fn head_summary(&self) -> Option<(u64, [u8; 32])> {
        self.lock().head.as_ref().map(|h| (h.counter, h.digest))
    }

    /// One slot per connection; `None` (and a refusal event) at the bound.
    pub fn try_slot(&self) -> Option<OwnedSemaphorePermit> {
        let slot = self.slots.clone().try_acquire_owned().ok();
        if slot.is_none() {
            self.emit(Event::Refused(Refusal::Busy));
        }
        slot
    }

    /// Reload if the registry file changed, or retry after a failure. Run this on a short timer.
    pub fn poll_registry(&self) {
        let reload = self.refresh();
        self.note(reload);
    }

    fn note(&self, reload: Reload) {
        match reload {
            Reload::Quiet => {}
            Reload::Failed => self.emit(Event::ReloadFailed),
            Reload::Recovered => self.emit(Event::ReloadRecovered),
        }
    }

    /// Read, verify and apply the registry if it changed. The I/O is outside the lock; the
    /// result is applied only if no other reload applied meanwhile, else the load is redone once.
    /// A failed load denies everyone and closes everything, and is retried at the next call.
    fn refresh(&self) -> Reload {
        self.refresh_with(&mut || {})
    }

    /// `refresh`, with `after_load` run between each load and its apply (a seam for tests to
    /// land a competing apply there). A load applies only if the generation, which every apply
    /// and every failure bumps, is the one it started from; comparing stamps is not enough,
    /// since a failure resets the stamp to `None`.
    fn refresh_with(&self, after_load: &mut dyn FnMut()) -> Reload {
        for _ in 0..2 {
            let (applied, generation) = {
                let state = self.lock();
                (state.stamp.clone(), state.generation)
            };
            let stamp = read_stamp(&self.path);
            if applied.as_ref() == Some(&stamp) {
                return Reload::Quiet;
            }
            let (loaded, head) = match load_head(&self.path) {
                Ok((loaded, head)) => (Ok(loaded), Some(head)),
                Err(error) => (Err(error), None),
            };
            after_load();
            let mut guard = self.lock();
            let state = &mut *guard;
            if state.generation != generation {
                continue;
            }
            state.generation += 1;
            return match state.gate.reload_from(loaded, &mut state.live) {
                Ok(_) => {
                    state.stamp = Some(stamp);
                    state.head = head;
                    if std::mem::take(&mut state.failed) {
                        Reload::Recovered
                    } else {
                        Reload::Quiet
                    }
                }
                Err(_) => {
                    state.stamp = None;
                    state.head = None;
                    if std::mem::replace(&mut state.failed, true) {
                        Reload::Quiet
                    } else {
                        Reload::Failed
                    }
                }
            };
        }
        Reload::Quiet
    }

    fn authorize(
        &self,
        hash: &[u8; 32],
        spki: &[u8],
        proof: &[u8],
    ) -> Result<Registration<'_>, Refusal> {
        let reload = self.refresh();
        let found = {
            let mut guard = self.lock();
            let state = &mut *guard;
            state.gate.authorize(hash, spki, proof).map(|device| {
                // A reconnecting phone replaces its older connection instead of queueing
                // behind it.
                state.live.close(device.device_key(), Closed::Replaced);
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let token = Cancel::default();
                state.live.tokens.insert(id, token.clone());
                state.live.register(device.device_key(), id);
                (device, id, token)
            })
        };
        self.note(reload);
        let (device, id, token) = found.map_err(|_| Refusal::NotAuthorized)?;
        Ok(Registration {
            serve: self,
            device,
            id,
            token,
        })
    }

    /// Run one connection from the phone's first frame (its E2EE v2 hello) to its end.
    /// Every refusal sends the same `unauthorized` reply and closes.
    pub async fn serve_connection<S>(&self, slot: OwnedSemaphorePermit, first: Message, mut data: S)
    where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        let _slot = slot;
        let admitted = match timeout(ADMISSION_TIMEOUT, self.admit(first, &mut data)).await {
            Ok(Ok(admitted)) => admitted,
            Ok(Err(refusal)) => return self.emit(Event::Refused(refusal)),
            Err(_) => return self.emit(Event::Refused(Refusal::Timeout)),
        };
        let (registration, mut seal, mut open) = admitted;
        let prefix = registration.device.approval_key().fingerprint().to_string()[..19].to_owned();
        self.emit(Event::Connected(prefix.clone()));
        self.session(&mut data, &mut seal, &mut open, &registration.token)
            .await;
        let _ = timeout(Duration::from_secs(1), data.close()).await;
        let replaced = registration.token.why() == Some(Closed::Replaced);
        drop(registration);
        self.emit(if replaced {
            Event::Replaced(prefix)
        } else {
            Event::Disconnected(prefix)
        });
    }

    async fn admit<S>(
        &self,
        first: Message,
        data: &mut S,
    ) -> Result<(Registration<'_>, Sealer, Opener), Refusal>
    where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        let transport = Transport::Relay(self.host.relay_host_id().to_owned());
        let Established {
            ready_json,
            transcript_hash,
            keys,
            ..
        } = respond(&*self.host, &first.into_data(), &transport).map_err(|_| Refusal::Handshake)?;
        let (mut seal, mut open) = host_channel(keys);
        data.send(Message::text(ready_json))
            .await
            .map_err(|_| Refusal::Handshake)?;
        let admitted = async {
            let frame = recv(data, &mut open)
                .await
                .map_err(|_| Refusal::Malformed)?;
            let (spki, proof) = parse_proof(&frame).ok_or(Refusal::Malformed)?;
            self.authorize(&transcript_hash, &spki, &proof)
        }
        .await;
        match admitted {
            Ok(registration) => {
                let reply = json!({"result":{"status":"authenticated"}});
                // A device removed since admission is told nothing, and is never `Connected`.
                if !self
                    .reply(data, &mut seal, &registration.token, reply)
                    .await
                {
                    let _ = data.close().await;
                    return Err(match registration.token.why() {
                        Some(Closed::Replaced) => Refusal::Replaced,
                        Some(Closed::Removed) => Refusal::NotAuthorized,
                        None => Refusal::Handshake,
                    });
                }
                Ok((registration, seal, open))
            }
            Err(refusal) => {
                let _ = send(data, &mut seal, json!({"error":"unauthorized"})).await;
                let _ = data.close().await;
                Err(refusal)
            }
        }
    }

    async fn session<S>(&self, data: &mut S, seal: &mut Sealer, open: &mut Opener, token: &Cancel)
    where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        loop {
            let frame = tokio::select! {
                biased;
                () = token.cancelled() => return,
                frame = timeout(IDLE_TIMEOUT, recv(data, open)) => frame,
            };
            let Ok(Ok(request)) = frame else { return };
            // The head is set with the gate; it is missing only while everyone is denied, and
            // then this connection is already closed.
            let Some(head) = self.lock().head.clone() else {
                return;
            };
            if !self
                .reply(data, seal, token, dispatch(&request, &head))
                .await
            {
                return;
            }
        }
    }

    /// Write one sealed reply unless the connection was closed. The token check and the enqueue
    /// happen under the state lock, which `close_device` also holds, so no frame follows a
    /// returned reload. Returns whether the reply was written.
    async fn reply<S>(&self, data: &mut S, seal: &mut Sealer, token: &Cancel, reply: Value) -> bool
    where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        let bytes = Zeroizing::new(reply.to_string());
        let Ok(frame) = seal.seal(Kind::Binary, bytes.as_bytes()) else {
            return false;
        };
        if std::future::poll_fn(|cx| data.poll_ready_unpin(cx))
            .await
            .is_err()
        {
            return false;
        }
        {
            let _guard = self.lock();
            if token.is_cancelled() || data.start_send_unpin(Message::binary(frame)).is_err() {
                return false;
            }
        }
        data.flush().await.is_ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofFrame {
    proof: Proof,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    spki_der: String,
    proof_der: String,
}

fn parse_proof(frame: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let ProofFrame { proof } = serde_json::from_slice(frame).ok()?;
    Some((
        STANDARD.decode(proof.spki_der).ok()?,
        STANDARD.decode(proof.proof_der).ok()?,
    ))
}

/// The one method family: `host.info`. Everything else is `unauthorized`.
fn dispatch(request: &[u8], head: &Head) -> Value {
    let Ok(Request { method, params }) = serde_json::from_slice(request) else {
        return json!({"error":"invalid"});
    };
    if method != METHOD_HOST_INFO {
        return json!({"error":"unauthorized"});
    }
    // `since_counter` and `include_pinned` belong to the phone-pin check (T25).
    let include_head = match &params {
        Value::Null => Some(false),
        Value::Object(map)
            if !map.contains_key("since_counter") && !map.contains_key("include_pinned") =>
        {
            match map.get("include_head") {
                None => Some(false),
                Some(Value::Bool(flag)) => Some(*flag),
                Some(_) => None,
            }
        }
        _ => None,
    };
    let Some(include_head) = include_head else {
        return json!({"error":"invalid"});
    };
    let mut result = json!({
        "versions": ["serve-provisional-1"],
        "features": [],
        "head": {"counter": head.counter, "digest": hex::encode(head.digest)},
    });
    if include_head {
        result["head_record"] = json!(STANDARD.encode(&head.record));
    }
    json!({"result": result})
}

#[cfg(test)]
mod tests {
    use super::*;
    use gentle_remote_host_signer::SoftwareSigner;
    use gentle_remote_registry_writer::{DeviceList, HARD_MAX_FILE_LEN, RegistryWriter};

    fn serve() -> (tempfile::TempDir, Arc<Serve>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        let signer = SoftwareSigner::generate();
        RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
        let host = Arc::new(HostIdentity::generate());
        (dir, Serve::open(path, host, |_| {}).unwrap())
    }

    /// Replace the registry with identical bytes in a new file (a new inode, a new stamp).
    fn replace(serve: &Serve) {
        let bytes = std::fs::read(&serve.path).unwrap();
        let next = serve.path.with_extension("next");
        std::fs::write(&next, bytes).unwrap();
        std::fs::rename(next, &serve.path).unwrap();
    }

    #[test]
    fn a_load_that_lost_a_race_is_discarded_even_when_the_stamp_looks_unchanged() {
        let (_dir, serve) = serve();
        let before = serve.lock().stamp.clone();
        replace(&serve);
        let mut races = 0;
        // A competing apply (here only its generation bump) lands between load and apply, both
        // times: nothing is applied, and the result is quiet.
        let reload = serve.refresh_with(&mut || {
            races += 1;
            serve.lock().generation += 1;
        });
        assert!(matches!(reload, Reload::Quiet));
        assert_eq!(races, 2);
        let state = serve.lock();
        assert!(state.stamp == before && state.head.is_some() && !state.failed);
        assert_eq!(state.generation, 2);
        drop(state);
        // Without a race the same change applies, and bumps the generation.
        serve.refresh();
        let state = serve.lock();
        assert!(state.stamp != before);
        assert_eq!(state.generation, 3);
    }

    #[test]
    fn a_race_lost_once_is_retried_and_the_second_load_applies() {
        let (_dir, serve) = serve();
        let before = serve.lock().stamp.clone();
        replace(&serve);
        let mut races = 0;
        serve.refresh_with(&mut || {
            races += 1;
            if races == 1 {
                serve.lock().generation += 1;
            }
        });
        assert_eq!(races, 2);
        assert!(serve.lock().stamp != before);
    }

    #[test]
    fn the_stamp_digest_covers_files_up_to_the_loaders_hard_limit() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        // Same length and zeros everywhere but the last byte, past the old 4 MiB cap.
        for (path, last) in [(&a, 0), (&b, 1)] {
            let mut bytes = vec![0; 5 << 20];
            *bytes.last_mut().unwrap() = last;
            std::fs::write(path, bytes).unwrap();
        }
        assert!(read_stamp(&a).digest != read_stamp(&b).digest);
        // Above the loader's limit nothing is hashed, and the load is refused as too large.
        let big = dir.path().join("big");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(HARD_MAX_FILE_LEN + 1)
            .unwrap();
        assert!(read_stamp(&big).digest.is_none());
        assert!(matches!(load_head(&big), Err(WriterError::TooLarge)));
    }
}
