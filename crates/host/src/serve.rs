//! `gentle-remote serve` core (T38a): admit paired phones through the revocation gate and
//! answer only `host.info`. The relay control loop, the CLI and the token provider are T38b.
//!
//! The gate and the live-connection registry share one mutex. Authorize plus register, and
//! reload plus `close_device`, are each one critical section, and admission first reloads when
//! the registry file changed on disk, so no connection is admitted on a stale registry.
//! `close_device` cancels the connection's token; the connection checks it right before every
//! write, and on the current-thread runtime `serve` uses nothing is written after the reload
//! returns. The socket itself is dropped when the connection task is next polled.
//! The wire here is provisional (EPIC-5 owns the final schema): see `docs/PROTOCOL.md`.
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{Sink, SinkExt, Stream};
use gentle_remote_e2ee::{
    DeviceKey, Established, Opener, Sealer, Transport, host_channel, respond,
};
use gentle_remote_pairing::METHOD_HOST_INFO;
use gentle_remote_registry_writer::load;
use gentle_remote_relay::HostIdentity;
use gentle_remote_revocation::{DeviceRef, RevocationGate, SessionId, SessionRegistry};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_util::sync::CancellationToken;

use crate::{
    pair_session::{recv, send},
    pair_wire::Request,
};

/// Concurrent phones, including those still in the handshake. A phone needs one connection;
/// four leaves room for a reconnect overlapping its stale connection and bounds the work an
/// unauthenticated peer can hold open.
pub const MAX_CONNECTIONS: usize = 4;
/// Handshake plus connection-key proof.
pub const ADMISSION_TIMEOUT: Duration = Duration::from_secs(20);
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
}

impl Refusal {
    pub fn category(self) -> &'static str {
        match self {
            Self::Handshake => "secure handshake rejected",
            Self::Malformed => "proof frame malformed",
            Self::NotAuthorized => "device not authorized",
            Self::Timeout => "handshake timed out",
            Self::Busy => "host busy",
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
    ReloadFailed,
}

impl Event {
    pub fn line(&self) -> String {
        match self {
            Self::Connected(fingerprint) => format!("Phone connected: {fingerprint}"),
            Self::Refused(refusal) => format!("Phone refused: {}", refusal.category()),
            Self::Disconnected(fingerprint) => format!("Phone disconnected: {fingerprint}"),
            Self::ReloadFailed => "Registry reload failed; all phones refused".into(),
        }
    }
}

#[derive(Default)]
struct Live {
    by_device: BTreeMap<DeviceKey, Vec<SessionId>>,
    tokens: BTreeMap<SessionId, CancellationToken>,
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
        let ids = self.by_device.remove(&device_key).unwrap_or_default();
        for id in &ids {
            if let Some(token) = self.tokens.remove(id) {
                token.cancel();
            }
        }
        ids.len()
    }
}

#[derive(Clone)]
struct Head {
    counter: u64,
    digest: [u8; 32],
    record: Vec<u8>,
}

type Stamp = (SystemTime, u64);

enum Reload {
    Unchanged,
    Done,
    Failed,
}

struct State {
    gate: RevocationGate,
    live: Live,
    path: PathBuf,
    stamp: Option<Stamp>,
    head: Option<Head>,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

fn head(path: &Path) -> Option<Head> {
    let loaded = load(path).ok()?;
    Some(Head {
        counter: loaded.head.counter(),
        digest: *loaded.head.digest(),
        record: loaded.records.last()?.encode().to_vec(),
    })
}

impl State {
    /// Reload when the file changed. The stamp is read before the load, so a change made
    /// during the load is seen next time. A failed reload denies everyone and closes everything.
    fn refresh(&mut self) -> Reload {
        let seen = stamp(&self.path);
        if seen == self.stamp {
            return Reload::Unchanged;
        }
        self.stamp = seen;
        self.head = head(&self.path);
        match self.gate.reload(&self.path, &mut self.live) {
            Ok(_) => Reload::Done,
            Err(_) => {
                self.head = None;
                Reload::Failed
            }
        }
    }
}

pub struct Serve {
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
    token: CancellationToken,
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
        let seen = stamp(&registry);
        let gate = RevocationGate::open(&registry).map_err(|_| INVALID)?;
        let head = head(&registry).ok_or(INVALID)?;
        Ok(Arc::new(Self {
            host,
            state: Mutex::new(State {
                gate,
                live: Live::default(),
                path: registry,
                stamp: seen,
                head: Some(head),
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

    /// Reload if the registry file changed. Run this on a short timer.
    pub fn poll_registry(&self) {
        let reload = self.lock().refresh();
        if matches!(reload, Reload::Failed) {
            self.emit(Event::ReloadFailed);
        }
    }

    fn authorize(
        &self,
        hash: &[u8; 32],
        spki: &[u8],
        proof: &[u8],
    ) -> Result<Registration<'_>, Refusal> {
        let (reload, found) = {
            let mut state = self.lock();
            let reload = state.refresh();
            let found = state.gate.authorize(hash, spki, proof).map(|device| {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let token = CancellationToken::new();
                state.live.tokens.insert(id, token.clone());
                state.live.register(device.device_key(), id);
                (device, id, token)
            });
            (reload, found)
        };
        if matches!(reload, Reload::Failed) {
            self.emit(Event::ReloadFailed);
        }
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
        drop(registration);
        self.emit(Event::Disconnected(prefix));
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
                send(data, &mut seal, reply)
                    .await
                    .map_err(|_| Refusal::Handshake)?;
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
        token: &CancellationToken,
    ) where
        S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin,
    {
        loop {
            let frame = tokio::select! {
                biased;
                () = token.cancelled() => return,
                frame = timeout(IDLE_TIMEOUT, recv(data, open)) => frame,
            };
            let Ok(Ok(request)) = frame else { return };
            let head = self.lock().head.clone();
            let reply = head.map_or_else(
                || json!({"error":"unauthorized"}),
                |head| dispatch(&request, &head),
            );
            // Checked right before the write: a removed device gets nothing more.
            if token.is_cancelled() || send(data, seal, reply).await.is_err() {
                return;
            }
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
