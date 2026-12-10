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
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{Sink, SinkExt, Stream};
use gentle_remote_e2ee::{
    DeviceKey, Established, Kind, Opener, Sealer, Transport, host_channel, respond,
};
use gentle_remote_pairing::{ApprovalKey, METHOD_HOST_INFO};
use gentle_remote_registry::{RECORD_LEN, Record};
use gentle_remote_registry_writer::{Loaded, WriterError, load_bytes, read_registry};
use gentle_remote_relay::HostIdentity;
use gentle_remote_revocation::{DeviceRef, RevocationGate, SessionId, SessionRegistry};
use gentle_remote_shell_client::DirStatus;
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
    approvals::{Approvals, METHOD_PERMISSION_RESPOND, Problem, Responder},
    pair_session::{recv, send},
    pair_wire::Request,
    relay_devices,
    requests::{Failure, METHOD_SESSION_PROMPT, Prompts, Requests},
    sessions::{self, NoSessions, SessionSource},
    subscribe::{NoFeeds, SessionFeeds, Subscriptions},
};

/// The read-only session list method (T10). Provisional, like the rest of this wire.
pub const METHOD_SESSION_LIST: &str = "session.list";
/// The read-only session event stream (T11) and its end. Provisional.
pub const METHOD_SESSION_SUBSCRIBE: &str = "session.subscribe";
pub const METHOD_SESSION_UNSUBSCRIBE: &str = "session.unsubscribe";

/// The most registry records one `host.info` answers (the current value; EPIC-5 may revise it).
/// A longer gap is paged by the phone through `since_counter`.
pub const MAX_HOST_INFO_RECORDS: usize = 256;

/// Concurrent phones, including those still in the handshake. A phone needs one connection;
/// four leaves room for a reconnect overlapping its stale connection and bounds the work an
/// unauthenticated peer can hold open.
pub const MAX_CONNECTIONS: usize = 4;
/// From the phone's hello being handed to `serve_connection` until the `authenticated` reply
/// is written: handshake, connection-key proof and reply. Short, because an unauthenticated
/// peer holds a slot for this long.
/// The phone's own dial and the relay's attach come before this clock starts.
pub const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
/// One reply must be written (ready, enqueued and flushed) within this long, or the
/// connection is closed.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Close a connection that sends no request for this long.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// While a phone follows a session, a sealed `{"event":"keepalive"}` (provisional) is written
/// whenever nothing was pushed or received for this long. The phone's reading it is not
/// required, but the write is: a connection whose write cannot complete within `WRITE_TIMEOUT`
/// is closed, so a phone that stopped reading is gone at most this plus `WRITE_TIMEOUT` later.
/// A leg that is dead but still accepts bytes is ended by the transport's own timeouts, which
/// these periodic writes make it notice. No WebSocket ping is used: the host cannot rely on the
/// relay forwarding a pong.
///
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(60);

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
    /// A reply could not be written within `WRITE_TIMEOUT`; the connection was closed.
    WriteStalled,
    /// The first failed reload of a streak; every retry fails quietly.
    ReloadFailed,
    /// A retry succeeded after `ReloadFailed`.
    ReloadRecovered,
    /// The session directory changed state; reported once per change, never per request.
    SessionDir(DirStatus),
    /// A signed prompt could not be written to its session's inbox; the class only. Reported
    /// once per class until a prompt is written again.
    Inbox(Failure),
    /// A signed approval could not be delivered; the class only. Reported once per class until a
    /// bridge answers an approval again.
    Approval(Problem),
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
            Self::WriteStalled => "Phone connection closed: write timed out".into(),
            Self::ReloadFailed => "Registry reload failed; all phones refused".into(),
            Self::ReloadRecovered => "Registry reload recovered".into(),
            // Written, but unconfirmed: the phone was told `accepted`.
            Self::Inbox(Failure::FeedSilent) => {
                format!("Prompt not confirmed: {}", Failure::FeedSilent.name())
            }
            Self::Inbox(class) => format!("Prompt not delivered: {}", class.name()),
            Self::Approval(class) => format!("Approval not delivered: {}", class.name()),
            Self::SessionDir(status) => match status {
                DirStatus::Ready => "Session list available",
                DirStatus::Missing => "Session list: session directory not found",
                DirStatus::NotPrivate => {
                    "Session list unavailable: session directory is not private"
                }
                DirStatus::ForeignOwner => {
                    "Session list unavailable: session directory is owned by another user"
                }
            }
            .into(),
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
    /// The whole verified chain in order (record `n` at index `n - 1`), shared so the per-request
    /// clone of a head stays cheap.
    records: Arc<Vec<[u8; RECORD_LEN]>>,
    /// Approval-key fingerprints of the devices in this verified registry.
    devices: BTreeSet<String>,
}

/// What identifies the registry's content: the SHA-256 of the exact bytes that are verified.
type Stamp = [u8; 32];

/// Read the registry with the loader's own checked read (a FIFO, a symlink or any other
/// non-regular file is refused, nothing blocks, and a file above the loader's size limit is
/// refused) and stamp the bytes. The same bytes are then verified, so there is one read.
fn read_stamped(path: &Path) -> Result<(Stamp, Vec<u8>), WriterError> {
    let bytes = read_registry(path)?;
    Ok((Sha256::digest(&bytes).into(), bytes))
}

/// One verified load: the loader's result and the head `host.info` serves, derived from it.
/// A registry whose head cannot be derived is a failed load.
fn load_head(bytes: &[u8]) -> Result<(Loaded, Head), WriterError> {
    let loaded = load_bytes(bytes)?;
    if loaded.records.is_empty() {
        return Err(WriterError::BadList("registry has no head record"));
    }
    let head = Head {
        counter: loaded.head.counter(),
        digest: *loaded.head.digest(),
        records: Arc::new(loaded.records.iter().map(Record::encode).collect()),
        devices: loaded
            .devices
            .devices()
            .iter()
            .map(|d| relay_devices::sidecar_key(&d.device().approval_key.fingerprint()))
            .collect(),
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
    sessions: Arc<dyn SessionSource>,
    feeds: Arc<dyn SessionFeeds>,
    /// Signed phone requests (`session.prompt`); `None` when this host takes none, and the method
    /// is then refused like any other unserved one.
    requests: Option<Requests>,
    /// Signed approvals (`permission.respond`); `None` when this host takes none.
    responder: Option<Responder>,
    /// The last session-directory state reported, so a state is reported once until it changes.
    dir_status: Mutex<DirStatus>,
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
        Self::open_with(registry, host, Arc::new(NoSessions), events)
    }

    /// `open`, answering `session.list` from `sessions`.
    pub fn open_with(
        registry: PathBuf,
        host: Arc<HostIdentity>,
        sessions: Arc<dyn SessionSource>,
        events: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Arc<Self>, &'static str> {
        Self::open_full(registry, host, sessions, Arc::new(NoFeeds), events)
    }

    /// `open_with`, and `session.subscribe` follows the sessions `feeds` opens.
    pub fn open_full(
        registry: PathBuf,
        host: Arc<HostIdentity>,
        sessions: Arc<dyn SessionSource>,
        feeds: Arc<dyn SessionFeeds>,
        events: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Arc<Self>, &'static str> {
        Self::open_inner(registry, host, sessions, feeds, None, None, events)
    }

    /// `open_full`, and a phone may send signed prompts, which `prompts` reads the sessions of
    /// and writes to (T39).
    pub fn open_prompts(
        registry: PathBuf,
        host: Arc<HostIdentity>,
        sessions: Arc<dyn SessionSource>,
        feeds: Arc<dyn SessionFeeds>,
        prompts: Arc<dyn Prompts>,
        events: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Arc<Self>, &'static str> {
        Self::open_signed(registry, host, sessions, feeds, prompts, None, events)
    }

    /// `open_prompts`, and with `approvals` a phone may also send signed `permission.respond`,
    /// which `approvals` forwards to the session's bridge (T41). `None` leaves the method
    /// refused, as on every host that was not started to take it.
    pub fn open_signed(
        registry: PathBuf,
        host: Arc<HostIdentity>,
        sessions: Arc<dyn SessionSource>,
        feeds: Arc<dyn SessionFeeds>,
        prompts: Arc<dyn Prompts>,
        approvals: Option<Arc<dyn Approvals>>,
        events: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Arc<Self>, &'static str> {
        // The host key the phone pinned at pairing is the one in every signed message.
        let fingerprint: [u8; 32] = Sha256::digest(host.public_key()).into();
        // Each failure class is said once; a delivered prompt ends the streak. The classes
        // already said are kept here, shared by the write tasks.
        let events = Arc::new(events);
        let said = Mutex::new(BTreeSet::new());
        let notice_events = events.clone();
        let requests = Requests::new(fingerprint, prompts).with_notice(Arc::new(move |failure| {
            let mut said = said.lock().unwrap_or_else(PoisonError::into_inner);
            match failure {
                None => said.clear(),
                Some(class) => {
                    if said.insert(class) {
                        notice_events(Event::Inbox(class));
                    }
                }
            }
        }));
        // Each class is said once; any answer from a bridge ends the streak.
        let responder = approvals.map(|approvals| {
            let said = Mutex::new(BTreeSet::new());
            let events = events.clone();
            Responder::new(fingerprint, approvals).with_notice(Arc::new(move |problem| {
                let mut said = said.lock().unwrap_or_else(PoisonError::into_inner);
                match problem {
                    None => said.clear(),
                    Some(class) => {
                        if said.insert(class) {
                            events(Event::Approval(class));
                        }
                    }
                }
            }))
        });
        Self::open_inner(
            registry,
            host,
            sessions,
            feeds,
            Some(requests),
            responder,
            move |event| events(event),
        )
    }

    fn open_inner(
        registry: PathBuf,
        host: Arc<HostIdentity>,
        sessions: Arc<dyn SessionSource>,
        feeds: Arc<dyn SessionFeeds>,
        requests: Option<Requests>,
        responder: Option<Responder>,
        events: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<Arc<Self>, &'static str> {
        const INVALID: &str = "could not verify approved device registry";
        let (seen, bytes) = read_stamped(&registry).map_err(|_| INVALID)?;
        let (loaded, head) = load_head(&bytes).map_err(|_| INVALID)?;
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
            sessions,
            feeds,
            requests,
            responder,
            dir_status: Mutex::new(DirStatus::Ready),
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

    /// The registry file this serves.
    pub fn registry_path(&self) -> &Path {
        &self.path
    }

    /// The approval-key fingerprints in the applied, verified registry; `None` while the
    /// registry cannot be verified (the gate then denies everyone, and nobody counts as removed).
    pub fn registered(&self) -> Option<BTreeSet<String>> {
        self.lock().head.as_ref().map(|h| h.devices.clone())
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

    /// Reports a session-directory state once, until it changes.
    fn note_session_dir(&self, status: DirStatus) {
        let previous = std::mem::replace(
            &mut *self
                .dir_status
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            status,
        );
        if previous != status {
            self.emit(Event::SessionDir(status));
        }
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
                (state.stamp, state.generation)
            };
            let read = read_stamped(&self.path).and_then(|(stamp, bytes)| {
                if applied == Some(stamp) {
                    return Ok(None);
                }
                load_head(&bytes).map(|(loaded, head)| Some((stamp, loaded, head)))
            });
            let (stamp, loaded, head) = match read {
                Ok(None) => return Reload::Quiet,
                Ok(Some((stamp, loaded, head))) => (Some(stamp), Ok(loaded), Some(head)),
                Err(error) => (None, Err(error), None),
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
                    state.stamp = stamp;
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
    pub async fn serve_connection<S>(&self, slot: OwnedSemaphorePermit, first: Message, data: S)
    where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        self.serve_connection_with(slot, first, data, |_: &str| {})
            .await;
    }

    /// `serve_connection`, running `authenticated` once, after the phone's proof was accepted
    /// and its `authenticated` reply was written (T14a: `serve` asks the relay to renew the
    /// phone's resume credential then). It is given the phone's approval-key fingerprint (the
    /// key of the relay-device sidecar) and never runs for a refused connection.
    pub async fn serve_connection_with<S>(
        &self,
        slot: OwnedSemaphorePermit,
        first: Message,
        mut data: S,
        authenticated: impl FnOnce(&str),
    ) where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        let _slot = slot;
        let admitted = match timeout(ADMISSION_TIMEOUT, self.admit(first, &mut data)).await {
            Ok(Ok(admitted)) => admitted,
            Ok(Err(refusal)) => return self.emit(Event::Refused(refusal)),
            Err(_) => return self.emit(Event::Refused(Refusal::Timeout)),
        };
        let (registration, mut seal, mut open) = admitted;
        authenticated(&relay_devices::sidecar_key(
            &registration.device.approval_key().fingerprint(),
        ));
        let prefix = registration.device.approval_key().fingerprint().to_string()[..19].to_owned();
        self.emit(Event::Connected(prefix.clone()));
        self.session(
            &mut data,
            &mut seal,
            &mut open,
            &registration.token,
            registration.device.approval_key(),
        )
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

    async fn session<S>(
        &self,
        data: &mut S,
        seal: &mut Sealer,
        open: &mut Opener,
        token: &Cancel,
        approval: &ApprovalKey,
    ) where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        // Dropping it, on any way out of this function, closes every feed.
        let mut subs = Subscriptions::default();
        loop {
            // A phone with nothing followed is closed when idle; one that follows a session has
            // nothing to say for long stretches, so it gets a keepalive write instead, which the
            // write deadline in `reply` turns into a close if the phone stopped reading.
            let idle = subs.is_empty();
            let wait = if idle {
                IDLE_TIMEOUT
            } else {
                KEEPALIVE_INTERVAL
            };
            // Cancel safety: `recv` awaits only `data.next()`, which loses nothing when dropped
            // (the WebSocket stream keeps its partial frame), and decrypts synchronously after a
            // whole message arrived, so the opener's counter moves once per frame. Dropping it
            // here, when a push or the timer wins the select, never drops or half-reads a frame.
            // A request split across reads is the WebSocket stream's to hold: tungstenite keeps
            // the bytes of an incomplete frame in its own buffer and yields a message only when
            // whole, so a cancelled `next()` leaves them there. There is no test that splits one
            // sealed frame across a push: the harness hands over whole `Message`s, so the byte
            // level below them is not reachable from it; the 50-push interleave test covers
            // the cancellations that the select does cause.
            let request = tokio::select! {
                biased;
                () = token.cancelled() => return,
                frame = timeout(wait, recv(data, open)) => match frame {
                    Ok(Ok(request)) => request,
                    Err(_) if !idle => {
                        if !self.reply(data, seal, token, json!({"event": "keepalive"})).await {
                            return;
                        }
                        continue;
                    }
                    _ => return,
                },
                pushed = subs.next_push(), if !idle => {
                    if !self.reply(data, seal, token, pushed).await {
                        return;
                    }
                    continue;
                }
            };
            // The head is set with the gate; it is missing only while everyone is denied, and
            // then this connection is already closed.
            let Some(head) = self.lock().head.clone() else {
                return;
            };
            let reply = match serde_json::from_slice::<Request>(&request) {
                Ok(Request { method, params }) if method == METHOD_SESSION_LIST => {
                    let empty = match &params {
                        Value::Null => true,
                        Value::Object(map) => map.is_empty(),
                        _ => false,
                    };
                    if empty {
                        // Read-only. A removed device ends the read; `reply` checks the token
                        // again under the lock before anything is enqueued.
                        let listed = tokio::select! {
                            biased;
                            () = token.cancelled() => return,
                            listed = self.sessions.list() => listed,
                        };
                        if let Some(status) = listed.dir {
                            self.note_session_dir(status);
                        }
                        sessions::reply(listed)
                    } else {
                        json!({"error":"invalid"})
                    }
                }
                Ok(Request { method, params }) if method == METHOD_SESSION_SUBSCRIBE => {
                    // Read-only, and cut short when the device is removed meanwhile.
                    tokio::select! {
                        biased;
                        () = token.cancelled() => return,
                        reply = subs.subscribe(&self.feeds, &params) => reply,
                    }
                }
                Ok(Request { method, params }) if method == METHOD_SESSION_UNSUBSCRIBE => {
                    subs.unsubscribe(&params)
                }
                Ok(Request { method, params })
                    if method == METHOD_SESSION_PROMPT && self.requests.is_some() =>
                {
                    let Some(requests) = &self.requests else {
                        return;
                    };
                    // The device's own registered approval key checks the signature. A removed
                    // device ends the request, whatever step it is at, so nothing is written for
                    // it afterwards.
                    tokio::select! {
                        biased;
                        () = token.cancelled() => return,
                        reply = requests.prompt_gated(approval, &params, |start| {
                            // Under the state lock, which `close_device` also holds: a device
                            // removed before this point never has its write started, and one
                            // removed after it has a write that is already past recall.
                            let _state = self.lock();
                            (!token.is_cancelled()).then(start)
                        }) => reply,
                    }
                }
                Ok(Request { method, params })
                    if method == METHOD_PERMISSION_RESPOND && self.responder.is_some() =>
                {
                    let Some(responder) = &self.responder else {
                        return;
                    };
                    // The pre-filter checks the connection's own device key. A device removed
                    // before the forward starts (checked under the state lock, which
                    // `close_device` also holds) or while it runs gets no reply and ends it; the
                    // bridge verifies against the signed registry itself in any case.
                    match responder.verify(approval, &params) {
                        Err(reply) => reply,
                        Ok(verified) => {
                            let forward = {
                                let _state = self.lock();
                                (!token.is_cancelled()).then(|| responder.forward(verified))
                            };
                            let Some(forward) = forward else {
                                return;
                            };
                            tokio::select! {
                                biased;
                                () = token.cancelled() => return,
                                reply = forward => reply,
                            }
                        }
                    }
                }
                _ => dispatch(
                    &request,
                    &head,
                    self.requests.is_some(),
                    self.responder.is_some(),
                ),
            };
            if !self.reply(data, seal, token, reply).await {
                return;
            }
        }
    }

    /// Write one sealed reply unless the connection was closed. The token check and the enqueue
    /// happen under the state lock, which `close_device` also holds, so no frame follows a
    /// returned reload. The whole write (readiness, enqueue, flush) ends at once when the
    /// connection is cancelled, and after `WRITE_TIMEOUT` otherwise, so a phone that stops
    /// reading cannot hold its socket and slot. Returns whether the reply was written.
    async fn reply<S>(&self, data: &mut S, seal: &mut Sealer, token: &Cancel, reply: Value) -> bool
    where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        let bytes = Zeroizing::new(reply.to_string());
        let Ok(frame) = seal.seal(Kind::Binary, bytes.as_bytes()) else {
            return false;
        };
        let write = async {
            std::future::poll_fn(|cx| data.poll_ready_unpin(cx))
                .await
                .ok()?;
            {
                let _guard = self.lock();
                if token.is_cancelled() || data.start_send_unpin(Message::binary(frame)).is_err() {
                    return None;
                }
            }
            data.flush().await.ok()
        };
        tokio::select! {
            biased;
            () = token.cancelled() => false,
            written = timeout(WRITE_TIMEOUT, write) => match written {
                Ok(written) => written.is_some(),
                Err(_) => {
                    self.emit(Event::WriteStalled);
                    false
                }
            },
        }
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

/// `host.info`; `session.list` is answered in `session` because it reads the live sessions.
/// Everything else is `unauthorized`.
fn dispatch(request: &[u8], head: &Head, prompts: bool, approvals: bool) -> Value {
    let Ok(Request { method, params }) = serde_json::from_slice(request) else {
        return json!({"error":"invalid"});
    };
    if method != METHOD_HOST_INFO {
        return json!({"error":"unauthorized"});
    }
    let Some(params) = InfoParams::parse(&params) else {
        return json!({"error":"invalid"});
    };
    let mut result = json!({
        "versions": ["serve-provisional-1"],
        "features": [METHOD_SESSION_LIST, METHOD_SESSION_SUBSCRIBE],
        "head": {"counter": head.counter, "digest": hex::encode(head.digest)},
    });
    if prompts {
        result["features"]
            .as_array_mut()
            .into_iter()
            .for_each(|features| features.push(json!(METHOD_SESSION_PROMPT)));
    }
    if approvals {
        result["features"]
            .as_array_mut()
            .into_iter()
            .for_each(|features| features.push(json!(METHOD_PERMISSION_RESPOND)));
    }
    let encode = |record: &[u8; RECORD_LEN]| json!(STANDARD.encode(record));
    if let Some(since) = params.since {
        // Record `n` is at index `n - 1`; a cursor that names no record (including one that
        // does not fit an index) fails the whole call.
        let Some(index) = since.checked_sub(1).and_then(|i| usize::try_from(i).ok()) else {
            return json!({"error":"invalid"});
        };
        let Some(pinned) = head.records.get(index) else {
            return json!({"error":"invalid"});
        };
        let after = &head.records[index + 1..];
        let page = &after[..after.len().min(MAX_HOST_INFO_RECORDS)];
        result["records"] = Value::Array(page.iter().map(encode).collect());
        if params.include_pinned {
            result["pinned_record"] = encode(pinned);
        }
    }
    if params.include_head {
        let last = head
            .records
            .last()
            .expect("a verified registry has a head record");
        result["head_record"] = encode(last);
    }
    json!({"result": result})
}

/// The optional `host.info` parameters. Anything of the wrong type refuses the whole call.
#[derive(Default)]
struct InfoParams {
    include_head: bool,
    include_pinned: bool,
    since: Option<u64>,
}

/// The largest integer a JSON number carries exactly (2^53 - 1).
const MAX_JSON_INT: u64 = (1 << 53) - 1;

impl InfoParams {
    fn parse(params: &Value) -> Option<Self> {
        let map = match params {
            Value::Null => return Some(Self::default()),
            Value::Object(map) => map,
            _ => return None,
        };
        let flag = |name: &str| match map.get(name) {
            None => Some(false),
            Some(Value::Bool(flag)) => Some(*flag),
            Some(_) => None,
        };
        let since = match map.get("since_counter") {
            None => None,
            Some(counter) => Some(counter.as_u64().filter(|n| *n <= MAX_JSON_INT)?),
        };
        Some(Self {
            include_head: flag("include_head")?,
            include_pinned: flag("include_pinned")?,
            since,
        })
    }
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

    /// What a failure streak leaves behind: nothing applied, so the next refresh must load.
    fn forget_stamp(serve: &Serve) {
        serve.lock().stamp = None;
    }

    #[test]
    fn a_load_that_lost_a_race_is_discarded_even_when_the_stamp_looks_unchanged() {
        let (_dir, serve) = serve();
        forget_stamp(&serve);
        let mut races = 0;
        // A competing apply (here only its generation bump) lands between load and apply, both
        // times: nothing is applied, and the result is quiet. The stamp is `None` before and
        // after, so only the generation can tell the load is stale.

        let reload = serve.refresh_with(&mut || {
            races += 1;
            serve.lock().generation += 1;
        });
        assert!(matches!(reload, Reload::Quiet));
        assert_eq!(races, 2);
        let state = serve.lock();
        assert!(state.stamp.is_none() && state.head.is_some() && !state.failed);
        assert_eq!(state.generation, 2);
        drop(state);
        // Without a race the same load applies, and bumps the generation.
        serve.refresh();
        let state = serve.lock();
        assert!(state.stamp.is_some());
        assert_eq!(state.generation, 3);
    }

    #[test]
    fn a_race_lost_once_is_retried_and_the_second_load_applies() {
        let (_dir, serve) = serve();
        forget_stamp(&serve);
        let mut races = 0;
        serve.refresh_with(&mut || {
            races += 1;
            if races == 1 {
                serve.lock().generation += 1;
            }
        });
        assert_eq!(races, 2);
        assert!(serve.lock().stamp.is_some());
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
        assert!(read_stamped(&a).unwrap().0 != read_stamped(&b).unwrap().0);
        // Above the loader's limit the read itself is refused as too large.
        let big = dir.path().join("big");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(HARD_MAX_FILE_LEN + 1)
            .unwrap();
        assert!(matches!(read_stamped(&big), Err(WriterError::TooLarge)));
    }
}
