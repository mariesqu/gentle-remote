//! Control WebSocket: `host-hello`, host proof, `host-hello-ack`, heartbeat and auth-refresh.
use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{net::TcpStream, sync::mpsc, time::Instant};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        protocol::{CloseFrame, WebSocketConfig, frame::coding::CloseCode},
    },
};
use tokio_util::sync::CancellationToken;

use crate::{
    RelayError, Secret,
    assign::Assignment,
    backoff::refresh_delay,
    identity::{HostIdentity, TokenIdentity, TokenProvider},
    now_ms,
    origin::{TransportPolicy, check_origin, fetch_token},
    proof::{self, Challenge, Context},
    random_unit,
};

pub type DataSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Ws = DataSocket;
pub type Splice = (DataSocket, Message);

const CAPABILITIES_HEADER: &str = "x-orca-host-capabilities";
const LEASE_HEADER: &str = "x-orca-relay-assignment-lease";
const CAPABILITY_PENDING_CONN_DETAILS: &str = "pending-conn-details";
const CONTROL_PATH: &str = "/v1/host/control";

#[derive(Debug, Clone)]
pub struct ControlConfig {
    pub app_version: String,
    /// Upgrade, hello, challenge and ack must complete within this.
    pub handshake_timeout: Duration,
    /// The relay pings every 15 s; this long without any frame means the link is dead.
    pub silence_timeout: Duration,
    /// Refresh fires uniformly in `[min, max]` before token `exp`.
    pub refresh_lead_min: Duration,
    pub refresh_lead_max: Duration,
    /// Wait before retrying a failed token fetch for a refresh.
    pub refresh_retry: Duration,
    /// Inbound frame limit; the relay's control socket limit is 1 MiB.
    pub max_frame_bytes: usize,
    /// Origin scheme policy and the bound on every token fetch.
    pub transport: TransportPolicy,
    /// Minimum time between two token uses (dial or refresh) so short-TTL tokens cannot make the
    /// host refresh in a tight loop.
    pub refresh_min_interval: Duration,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            app_version: format!("gentle-remote-host/{}", env!("CARGO_PKG_VERSION")),
            handshake_timeout: Duration::from_secs(15),
            silence_timeout: Duration::from_secs(75),
            refresh_lead_min: Duration::from_secs(60),
            refresh_lead_max: Duration::from_secs(120),
            refresh_retry: Duration::from_secs(5),
            max_frame_bytes: 1024 * 1024,
            transport: TransportPolicy::default(),
            refresh_min_interval: Duration::from_secs(15),
        }
    }
}

/// Rebind material from one active control session. In memory only: no `Serialize`, redacted
/// `Debug`. Bound to the cell URL that issued it: [`connect`] never sends it to another cell.
pub struct ResumeState {
    generation: u64,
    secret: Secret,
    cell_url: String,
}

impl ResumeState {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The cell (exact `cellUrl` bytes) whose relay process issued this state.
    pub fn cell_url(&self) -> &str {
        &self.cell_url
    }
}

impl fmt::Debug for ResumeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeState")
            .field("generation", &self.generation)
            .field("cell_url", &self.cell_url)
            .finish_non_exhaustive()
    }
}

/// What the relay reported in `host-hello-ack`.
#[derive(Clone)]
pub struct ActiveInfo {
    pub generation: u64,
    pub lease_expires_at: u64,
    pub active_conn_ids: Vec<String>,
    /// Raw `pendingConns` entries (`connId`, `connTicket`, ...); the data leg (T5) consumes them.
    /// Tickets are credentials: they are never printed by `Debug`.
    pub pending_conns: Vec<Value>,
}

impl fmt::Debug for ActiveInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveInfo")
            .field("generation", &self.generation)
            .field("lease_expires_at", &self.lease_expires_at)
            .field("active_conns", &self.active_conn_ids.len())
            .field("pending_conns", &self.pending_conns.len())
            .finish()
    }
}

/// Frame `type` for logs; frame bodies can carry connection tickets and are never printed.
pub(crate) fn frame_type(v: &Value) -> &str {
    v.get("type").and_then(Value::as_str).unwrap_or("?")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// Local cancellation; a normal close frame was sent.
    Cancelled,
    Remote {
        code: Option<u16>,
        reason: String,
    },
    SilenceTimeout,
    /// A refresh token had different identity claims; the session was closed rather than send it.
    RefreshIdentityChanged,
    Transport(String),
}

pub enum ControlEvent {
    /// Any frame that is not heartbeat bookkeeping (`connection-open`, `invite-created`, `drain`, ...).
    /// `Debug` prints only its `type`.
    Message(Value),
    Closed(CloseReason),
}

impl fmt::Debug for ControlEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(v) => f.debug_tuple("Message").field(&frame_type(v)).finish(),
            Self::Closed(r) => f.debug_tuple("Closed").field(r).finish(),
        }
    }
}

pub struct ControlSession<P> {
    ws: Ws,
    cell_url: String,
    provider: Arc<P>,
    identity: TokenIdentity,
    cfg: ControlConfig,
    cancel: CancellationToken,
    active: ActiveInfo,
    resume: Option<ResumeState>,
    rebound: bool,
    /// Frames an install read while waiting for its answer; `next_event` returns them first.
    backlog: VecDeque<Value>,
    handle: ControlHandle,
    commands: mpsc::UnboundedReceiver<Value>,
    /// A command taken off `commands` and not yet fully sent.
    outgoing: Option<Value>,
    next_refresh: Instant,
    /// When the current token was last used (dial or refresh); paces refreshes of short-TTL tokens.
    last_token_at: Instant,
    /// A token fetch for a refresh that is in flight. Polled inside `next_event`'s select so pings
    /// keep being answered while the issuer is slow.
    fetch: Option<FetchFuture>,
    /// The shortest token lifetime the floor-above-lifetime warning was logged for.
    floor_warned_for: Option<Duration>,
    last_rx: Instant,
}

fn random_id() -> Result<String, RelayError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| RelayError::Protocol("randomness unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

/// Why a resume credential could not be installed. Never carries relay text: a refusal names
/// its code only when it is one of the relay's own known codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallError {
    Timeout,
    Refused(Option<&'static str>),
    Closed,
}

fn known_code(code: &str) -> Option<&'static str> {
    [
        "invalid_relay_basis",
        "invalid_direct_authorization",
        "current_hash_mismatch",
        "rate_limit_exceeded",
        "authorization_expired",
        "database_transient",
        "control_operation_failed",
        "unknown_control_message",
    ]
    .into_iter()
    .find(|known| *known == code)
}

/// Sends control commands into a session that another task is polling.
#[derive(Clone, Debug)]
pub struct ControlHandle(mpsc::UnboundedSender<Value>);

impl ControlHandle {
    /// A handle and the queue its session drains (also usable to test a caller of `revoke_device`).
    pub fn channel() -> (Self, mpsc::UnboundedReceiver<Value>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self(tx), rx)
    }

    /// Queue `device-revoke` for a relay device; returns its request ID. The relay answers
    /// `device-revoked` (or `control-error`) with that ID. `None` when it could not be queued.
    pub fn revoke_device(&self, relay_device_id: &str) -> Option<String> {
        let req_id = random_id().ok()?;
        let frame =
            json!({"type": "device-revoke", "reqId": req_id, "relayDeviceId": relay_device_id});
        self.0.send(frame).ok().map(|()| req_id)
    }

    /// Queue `device-resume-confirm` for the resume connection `basis_conn_id`; returns its
    /// request ID. The relay answers `device-resume-confirmed` (its `renewed` says whether the
    /// 30-day credential was extended) or `control-error`, both with that ID. Send it only once
    /// the phone behind the connection has proved itself. `None` when it could not be queued.
    pub fn confirm_resume(&self, basis_conn_id: &str) -> Option<String> {
        let req_id = random_id().ok()?;
        let frame = json!({
            "type": "device-resume-confirm", "v": 1, "reqId": req_id,
            "basisConnId": basis_conn_id,
        });
        self.0.send(frame).ok().map(|()| req_id)
    }
}

type FetchFuture =
    Pin<Box<dyn Future<Output = Result<(String, TokenIdentity), RelayError>> + Send>>;

impl<P> fmt::Debug for ControlSession<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlSession")
            .field("generation", &self.active.generation)
            .finish_non_exhaustive()
    }
}

fn transport(e: impl fmt::Display) -> RelayError {
    RelayError::Transport(e.to_string())
}

/// Whether the refresh floor warrants a warning for a token of this full `lifetime`: only when
/// the floor exceeds it, and only for a lifetime shorter than the last one warned about (so
/// refreshed tokens of the same lifetime stay quiet, a genuinely shorter token warns again).
/// Without `iat` the lifetime is the time left when the token arrived, which jitters by about a
/// second between refreshes, so "shorter" means shorter by more than max(2 s, 5%).
fn floor_warning_due(lifetime: Duration, floor: Duration, warned_for: Option<Duration>) -> bool {
    lifetime < floor
        && warned_for.is_none_or(|w| {
            let tolerance = Duration::from_secs(2).max(w / 20);
            lifetime + tolerance < w
        })
}

/// The update `schedule_refresh` performs per scheduled refresh: decides whether to warn and, if
/// so, records the lifetime warned for. Returns whether to warn.
fn note_floor_warning(
    warned_for: &mut Option<Duration>,
    lifetime: Duration,
    floor: Duration,
) -> bool {
    let due = floor_warning_due(lifetime, floor, *warned_for);
    if due {
        *warned_for = Some(lifetime);
    }
    due
}

/// `http(s)://host` → `ws(s)://host/v1/host/control`, touching nothing else.
fn ws_url(cell_url: &str, path: &str) -> Result<String, RelayError> {
    let rest = cell_url
        .strip_prefix("https://")
        .map(|r| ("wss://", r))
        .or_else(|| cell_url.strip_prefix("http://").map(|r| ("ws://", r)))
        .ok_or(RelayError::Protocol("cellUrl is not http(s)"))?;
    Ok(format!("{}{}{path}", rest.0, rest.1))
}

fn text_frame(v: &Value) -> Message {
    Message::text(v.to_string())
}

/// Dials the control socket for `assignment` and completes the handshake. The cell URL must be
/// `https://` (or loopback `http://` under the test option).
///
/// `resume` is the rebind material of a previous session. It is sent only to the cell that issued
/// it (a different `cell_url` drops it unsent). It is consumed (`None` afterwards) when the relay
/// refuses the rebind (the transcript disagrees only on the resume fields, or it closes during the
/// handshake: one plain hello follows on a new socket with a fresh token) or when the rebind
/// succeeds. On any other failure (transport, timeout, token, cancel) it is kept so the caller can
/// retry the rebind. The origin checked in the proof is `assignment.cell_url`, byte for byte.
pub async fn connect<P: TokenProvider>(
    host: &HostIdentity,
    assignment: &Assignment,
    provider: Arc<P>,
    resume: &mut Option<ResumeState>,
    cfg: &ControlConfig,
    cancel: &CancellationToken,
) -> Result<ControlSession<P>, RelayError> {
    check_origin(&assignment.cell_url, &cfg.transport)?;
    if resume
        .as_ref()
        .is_some_and(|r| r.cell_url != assignment.cell_url)
    {
        tracing::info!("resume state belongs to another cell; dropped without sending");
        *resume = None;
    }
    if let Some(r) = resume.as_ref() {
        match dial(host, assignment, &provider, Some(r), cfg, cancel).await {
            Err(RelayError::Proof(p)) if p.is_resume_mismatch() => {
                tracing::info!(
                    "relay refused rebind (resume mismatch); falling back to a fresh hello"
                );
                *resume = None;
            }
            Err(RelayError::ClosedInHandshake(code)) => {
                tracing::info!(
                    ?code,
                    "relay closed during rebind; falling back to a fresh hello"
                );
                *resume = None;
            }
            Ok(mut s) => {
                *resume = None;
                s.rebound = true;
                return Ok(s);
            }
            Err(e) => return Err(e),
        }
    }
    dial(host, assignment, &provider, None, cfg, cancel).await
}

async fn dial<P: TokenProvider>(
    host: &HostIdentity,
    assignment: &Assignment,
    provider: &Arc<P>,
    resume: Option<&ResumeState>,
    cfg: &ControlConfig,
    cancel: &CancellationToken,
) -> Result<ControlSession<P>, RelayError> {
    let token = fetch_token(provider.as_ref(), &cfg.transport, cancel).await?;
    let identity =
        TokenIdentity::parse(&token).map_err(|e| RelayError::MalformedToken(e.0.clone()))?;

    let mut req = ws_url(&assignment.cell_url, CONTROL_PATH)?
        .into_client_request()
        .map_err(transport)?;
    let h = req.headers_mut();
    h.insert(
        "authorization",
        format!("Bearer {token}").parse().map_err(transport)?,
    );
    h.insert(
        CAPABILITIES_HEADER,
        CAPABILITY_PENDING_CONN_DETAILS.parse().map_err(transport)?,
    );
    h.insert(
        LEASE_HEADER,
        assignment.lease.expose().parse().map_err(transport)?,
    );
    drop(token);
    let connector = crate::tls::connector()?;

    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(cfg.max_frame_bytes))
        .max_frame_size(Some(cfg.max_frame_bytes));
    // Set once the WebSocket upgrade finished: from then on a failure or stall is the relay's.
    let upgraded = AtomicBool::new(false);
    let work = async {
        let (mut ws, _) = connect_async_tls_with_config(req, Some(ws_cfg), true, Some(connector))
            .await
            .map_err(|e| match &e {
                // Only the status and the content type are kept; never the body.
                tokio_tungstenite::tungstenite::Error::Http(res) => RelayError::HttpAnswer {
                    status: res.status().as_u16(),
                    html: res
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| {
                            v.trim_start().to_ascii_lowercase().starts_with("text/html")
                        }),
                },
                _ => crate::tls::dial_error(&e, RelayError::Dial, RelayError::CertificateRejected),
            })?;
        upgraded.store(true, Ordering::Relaxed);
        let active = handshake(
            &mut ws,
            host,
            assignment,
            &identity,
            resume,
            &cfg.app_version,
        )
        .await;
        match active {
            Ok(active) => Ok((ws, active)),
            Err(e) => {
                let _ = ws.close(None).await;
                Err(e)
            }
        }
    };
    let (ws, (active, secret)) = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(RelayError::Cancelled),
        r = tokio::time::timeout(cfg.handshake_timeout, work) => r.map_err(|_| {
            if upgraded.load(Ordering::Relaxed) {
                RelayError::HandshakeTimeout
            } else {
                RelayError::Dial("connect timed out before the upgrade finished".into())
            }
        })??,
    };

    let now = Instant::now();
    let (handle, commands) = ControlHandle::channel();
    let mut session = ControlSession {
        ws,
        cell_url: assignment.cell_url.clone(),
        provider: Arc::clone(provider),
        identity,
        cfg: cfg.clone(),
        cancel: cancel.clone(),
        resume: Some(ResumeState {
            generation: active.generation,
            secret,
            cell_url: assignment.cell_url.clone(),
        }),
        active,
        rebound: false,
        backlog: VecDeque::new(),
        handle,
        commands,
        outgoing: None,
        next_refresh: now,
        last_token_at: now,
        fetch: None,
        floor_warned_for: None,
        last_rx: now,
    };
    session.schedule_refresh();
    Ok(session)
}

async fn handshake(
    ws: &mut Ws,
    host: &HostIdentity,
    assignment: &Assignment,
    identity: &TokenIdentity,
    resume: Option<&ResumeState>,
    app_version: &str,
) -> Result<(ActiveInfo, Secret), RelayError> {
    let mut hello = json!({
        "type": "host-hello", "v": 1,
        "relayHostId": host.relay_host_id(),
        "assignmentEpoch": assignment.assignment_epoch,
        "hostPublicKeyB64": STANDARD.encode(host.public_key()),
        "appVersion": app_version,
    });
    if let Some(r) = resume {
        hello["previousGeneration"] = json!(r.generation);
        hello["controlResumeSecret"] = json!(r.secret.expose());
    }
    ws.send(text_frame(&hello)).await.map_err(transport)?;
    drop(hello);

    let mut answered = false;
    loop {
        let msg = match ws.next().await {
            None => return Err(RelayError::ClosedInHandshake(None)),
            Some(Err(e)) => return Err(transport(e)),
            Some(Ok(m)) => m,
        };
        let text = match msg {
            Message::Text(t) => t,
            Message::Close(f) => {
                return Err(RelayError::ClosedInHandshake(f.map(|f| u16::from(f.code))));
            }
            _ => continue,
        };
        let v: Value = serde_json::from_str(text.as_str())
            .map_err(|_| RelayError::Protocol("frame is not json"))?;
        let str_of = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        match v.get("type").and_then(Value::as_str) {
            Some("host-challenge") if !answered => {
                let ch = Challenge {
                    challenge_id: str_of("challengeId")
                        .ok_or(RelayError::Protocol("challenge fields"))?,
                    relay_ephemeral_public_key_b64: str_of("relayEphemeralPublicKeyB64")
                        .ok_or(RelayError::Protocol("challenge fields"))?,
                    nonce_b64: str_of("nonceB64")
                        .ok_or(RelayError::Protocol("challenge fields"))?,
                    ciphertext_b64: str_of("ciphertextB64")
                        .ok_or(RelayError::Protocol("challenge fields"))?,
                    expires_at: v
                        .get("expiresAt")
                        .and_then(Value::as_u64)
                        .ok_or(RelayError::Protocol("challenge fields"))?,
                };
                let cx = Context {
                    // The origin we dialled == the cellUrl from assign, compared by exact bytes.
                    relay_origin: &assignment.cell_url,
                    user_id: &identity.sub,
                    profile_id: &identity.prof,
                    organization_id: identity.org.as_deref().unwrap_or_default(),
                    relay_host_id: host.relay_host_id(),
                    host_public_key: *host.public_key(),
                    host_keys: host.keys(),
                    assignment_epoch: assignment.assignment_epoch,
                    previous_generation: resume.map(|r| r.generation),
                    resume_requested: resume.is_some(),
                };
                let proof_b64 = proof::answer_challenge(&ch, &cx, now_ms())?;
                let ack = json!({ "type": "host-challenge-ack", "challengeId": ch.challenge_id, "proofB64": proof_b64 });
                ws.send(text_frame(&ack)).await.map_err(transport)?;
                answered = true;
            }
            Some("host-hello-ack") if answered => return parse_ack(&v),
            Some("ping") => ws.send(pong_for(&v)).await.map_err(transport)?,
            _ => return Err(RelayError::Protocol("unexpected frame during handshake")),
        }
    }
}

fn pong_for(ping: &Value) -> Message {
    text_frame(&json!({ "type": "pong", "t": ping.get("t").cloned().unwrap_or(Value::Null) }))
}

fn parse_ack(v: &Value) -> Result<(ActiveInfo, Secret), RelayError> {
    let bad = RelayError::Protocol("malformed host-hello-ack");
    let secret = v
        .get("controlResumeSecret")
        .and_then(Value::as_str)
        .ok_or(RelayError::Protocol("malformed host-hello-ack"))?;
    if URL_SAFE_NO_PAD.decode(secret).map(|b| b.len()) != Ok(32) {
        return Err(bad);
    }
    let strings = |k: &str| -> Option<Vec<String>> {
        v.get(k)?
            .as_array()?
            .iter()
            .map(|x| x.as_str().map(str::to_owned))
            .collect()
    };
    let active = ActiveInfo {
        generation: v
            .get("generation")
            .and_then(Value::as_u64)
            .ok_or(RelayError::Protocol("malformed host-hello-ack"))?,
        lease_expires_at: v
            .get("leaseExpiresAt")
            .and_then(Value::as_u64)
            .ok_or(RelayError::Protocol("malformed host-hello-ack"))?,
        active_conn_ids: strings("activeConnIds")
            .ok_or(RelayError::Protocol("malformed host-hello-ack"))?,
        pending_conns: v
            .get("pendingConns")
            .and_then(Value::as_array)
            .cloned()
            .ok_or(RelayError::Protocol("malformed host-hello-ack"))?,
    };
    Ok((active, Secret::new(secret)))
}

fn peer_frame(
    frame: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> Result<Option<Message>, RelayError> {
    match frame {
        Some(Ok(frame @ (Message::Text(_) | Message::Binary(_)))) => Ok(Some(frame)),
        Some(Ok(Message::Ping(_) | Message::Pong(_))) => Ok(None),
        Some(Ok(Message::Close(frame))) => match frame.map(|f| u16::from(f.code)) {
            // Orca BAD_OUTER_CREDENTIAL: invalid host data ticket.
            Some(4401) => Err(RelayError::RejectedAfterUpgrade),
            code => Err(RelayError::AttachClosed { code }),
        },
        _ => Err(RelayError::AttachInterrupted),
    }
}

async fn data_phases<T, U>(
    deadline: Instant,
    budget: Duration,
    invite: Option<Duration>,
    upgrade_cap: Duration,
    upgrade: impl Future<Output = Result<T, RelayError>>,
    confirm: impl AsyncFnOnce(T) -> Result<U, RelayError>,
) -> Result<U, RelayError> {
    let expired = |error| invite.map_or(error, RelayError::InviteExpired);
    let upgrade_deadline = Instant::now() + upgrade_cap;
    let upgrade_error = if upgrade_deadline < deadline {
        RelayError::DataAttachTimeout(upgrade_cap, "upgrade cap")
    } else {
        expired(RelayError::DataAttachTimeout(budget, "overall budget"))
    };
    let socket = tokio::select! {
        biased;
        () = tokio::time::sleep_until(upgrade_deadline.min(deadline)) => return Err(upgrade_error),
        result = upgrade => result?,
    };
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => Err(expired(RelayError::HandshakeTimeout)),
        result = confirm(socket) => result,
    }
}

/// What attaching a data leg needs from a control session, owned, so attaches can run on
/// their own tasks while the session keeps being polled. Stops when the session is cancelled.
#[derive(Clone)]
pub struct DataAttacher {
    cell_url: String,
    cancel: CancellationToken,
    generation: u64,
    max_frame_bytes: usize,
    handshake_timeout: Duration,
}

impl<P: TokenProvider> ControlSession<P> {
    /// An attacher for this session as it is now (same cell, generation and cancellation).
    pub fn data_attacher(&self) -> DataAttacher {
        DataAttacher {
            cell_url: self.cell_url.clone(),
            cancel: self.cancel.clone(),
            generation: self.generation(),
            max_frame_bytes: self.cfg.max_frame_bytes,
            handshake_timeout: self.cfg.handshake_timeout,
        }
    }

    /// See [`DataAttacher::attach_data`].
    pub async fn attach_data(
        &self,
        conn_id: &str,
        ticket: &str,
        deadline: Instant,
        budget: Duration,
        invite: Option<Duration>,
    ) -> Result<Splice, RelayError> {
        self.data_attacher()
            .attach_data(conn_id, ticket, deadline, budget, invite)
            .await
    }
}

impl DataAttacher {
    /// The relay sends no host ACK. The phone initiates E2EE v2, so its first frame
    /// confirms the splice only; it is not evidence of a secure handshake.
    /// `invite` is the remaining invite lifetime when it limits `deadline`.
    pub async fn attach_data(
        &self,
        conn_id: &str,
        ticket: &str,
        deadline: Instant,
        budget: Duration,
        invite: Option<Duration>,
    ) -> Result<Splice, RelayError> {
        if conn_id.is_empty()
            || !conn_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || ticket.is_empty()
        {
            return Err(RelayError::Protocol("invalid data attachment"));
        }
        let url = ws_url(&self.cell_url, &format!("/v1/host/data/{conn_id}"))?;
        let connector = crate::tls::connector().map_err(|e| match e {
            RelayError::TrustStore(m) => RelayError::DataTrustStore(m),
            other => other,
        })?;
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(self.max_frame_bytes))
            .max_frame_size(Some(self.max_frame_bytes));
        let upgrade = async {
            let (mut ws, _) = connect_async_tls_with_config(url, Some(cfg), true, Some(connector))
                .await
                .map_err(|e| {
                    crate::tls::dial_error(
                        &e,
                        |_| RelayError::DataUpgrade,
                        RelayError::DataCertificateRejected,
                    )
                })?;
            ws.send(text_frame(&json!({
                "type": "host-data-auth", "v": 1, "connTicket": ticket, "generation": self.generation
            })))
            .await
            .map_err(|_| RelayError::AttachInterrupted)?;
            Ok::<_, RelayError>(ws)
        };
        let confirm = async |mut ws: Ws| {
            loop {
                if let Some(frame) = peer_frame(ws.next().await)? {
                    return Ok((ws, frame));
                }
            }
        };
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(RelayError::Cancelled),
            result = data_phases(deadline, budget, invite, self.handshake_timeout, upgrade, confirm) => result,
        }
    }
}

impl<P: TokenProvider> ControlSession<P> {
    pub fn active(&self) -> &ActiveInfo {
        &self.active
    }

    /// True when the relay accepted a rebind of the previous control session.
    pub fn rebound(&self) -> bool {
        self.rebound
    }

    pub fn generation(&self) -> u64 {
        self.active.generation
    }

    /// Hands out the rebind material for the *next* dial of the same relay process. Returns
    /// `None` the second time. The caller must keep it in memory only.
    pub fn take_resume_state(&mut self) -> Option<ResumeState> {
        self.resume.take()
    }

    /// Sends one control message (seam for invite/revoke/data-leg commands, T5).
    pub async fn send(&mut self, v: &Value) -> Result<(), RelayError> {
        self.ws.send(text_frame(v)).await.map_err(transport)
    }

    /// Installs the hash of a phone's resume credential (`newResumeTokenHash`, the unpadded
    /// base64url SHA-256 of the token text). The host's authenticated control session authorizes
    /// it (`authenticated-direct`): the relay-basis alternative expires with the invite lease,
    /// which the local confirmation can outlast. Replaces any current credential of the device.
    /// Waits for the matching `device-credential-installed`. Every other frame that arrives
    /// meanwhile (a `conn-open`, say) is kept and returned by the next `next_event`; a
    /// `control-error` with no request ID cannot be matched to anything, so it fails the
    /// install at once.
    pub async fn install_resume_credential(
        &mut self,
        relay_device_id: &str,
        token_hash: &str,
        within: Duration,
    ) -> Result<(), InstallError> {
        let (req_id, direct_auth_id) = (
            random_id().map_err(|_| InstallError::Closed)?,
            random_id().map_err(|_| InstallError::Closed)?,
        );
        self.send(&json!({
            "type": "device-credential-install", "v": 1, "reqId": req_id,
            "relayDeviceId": relay_device_id, "newResumeTokenHash": token_hash,
            "authorization": {"mode": "authenticated-direct", "directAuthId": direct_auth_id},
        }))
        .await
        .map_err(|_| InstallError::Closed)?;
        let answered = async {
            loop {
                match self.poll_event().await {
                    ControlEvent::Message(v) => {
                        let ours = v["reqId"] == req_id;
                        match frame_type(&v) {
                            "device-credential-installed" if ours => return Ok(()),
                            "control-error" if ours || v.get("reqId").is_none() => {
                                let code = v["code"].as_str().and_then(known_code);
                                return Err(InstallError::Refused(code));
                            }
                            _ => self.backlog.push_back(v),
                        }
                    }
                    ControlEvent::Closed(_) => return Err(InstallError::Closed),
                }
            }
        };
        tokio::time::timeout(within, answered)
            .await
            .map_err(|_| InstallError::Timeout)?
    }

    /// A cloneable sender for control commands that can be issued while another task polls
    /// `next_event`; the session sends them in its own loop.
    pub fn handle(&self) -> ControlHandle {
        self.handle.clone()
    }

    fn schedule_refresh(&mut self) {
        let wait = refresh_delay(
            self.identity.exp,
            now_ms(),
            self.cfg.refresh_lead_min,
            self.cfg.refresh_lead_max,
            random_unit(),
        );
        let lifetime = self.identity.lifetime(now_ms() / 1000);
        if note_floor_warning(
            &mut self.floor_warned_for,
            lifetime,
            self.cfg.refresh_min_interval,
        ) {
            tracing::warn!(
                floor_ms = self.cfg.refresh_min_interval.as_millis() as u64,
                token_lifetime_ms = lifetime.as_millis() as u64,
                lifetime_basis = self.identity.lifetime_basis(),
                "refresh floor is longer than the token lifetime; tokens may expire before they are refreshed"
            );
        }
        // Short-TTL tokens are always inside the refresh window; never refresh faster than the floor.
        let earliest = self.last_token_at + self.cfg.refresh_min_interval;
        self.next_refresh = (Instant::now() + wait).max(earliest);
    }

    /// Starts a bounded, cancellable token fetch for a refresh. It is polled by `next_event`
    /// alongside the socket, so a slow issuer never delays pongs.
    fn start_fetch(&mut self) {
        let provider = Arc::clone(&self.provider);
        let policy = self.cfg.transport;
        let cancel = self.cancel.clone();
        self.fetch = Some(Box::pin(async move {
            let t = fetch_token(provider.as_ref(), &policy, &cancel).await?;
            let i = TokenIdentity::parse(&t).map_err(|e| RelayError::MalformedToken(e.0))?;
            Ok((t, i))
        }));
    }

    /// Sends `auth-refresh` for a fetched token, but only if its identity claims are identical.
    async fn finish_refresh(
        &mut self,
        fetched: Result<(String, TokenIdentity), RelayError>,
    ) -> Result<(), CloseReason> {
        let (token, ident) = match fetched {
            Ok(v) => v,
            Err(RelayError::Cancelled) => return Err(CloseReason::Cancelled),
            Err(e) => {
                tracing::warn!(error = %e, "token refresh failed; will retry");
                self.next_refresh = Instant::now() + self.cfg.refresh_retry;
                return Ok(());
            }
        };
        self.last_token_at = Instant::now();
        if !ident.same_identity(&self.identity) {
            tracing::error!(
                "refresh token carries different identity claims; closing instead of sending"
            );
            return Err(CloseReason::RefreshIdentityChanged);
        }
        self.ws
            .send(text_frame(
                &json!({ "type": "auth-refresh", "relayJwt": token }),
            ))
            .await
            .map_err(|e| CloseReason::Transport(e.to_string()))?;
        self.identity = ident;
        self.schedule_refresh();
        Ok(())
    }

    /// Drives the session: answers pings, refreshes authorization, enforces the silence timeout and
    /// cancellation, and returns the next frame the caller must handle. After `Closed` the session
    /// must not be polled again.
    pub async fn next_event(&mut self) -> ControlEvent {
        match self.backlog.pop_front() {
            Some(kept) => ControlEvent::Message(kept),
            None => self.poll_event().await,
        }
    }

    async fn poll_event(&mut self) -> ControlEvent {
        loop {
            let silence_at = self.last_rx + self.cfg.silence_timeout;
            let cancel = self.cancel.clone();
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    self.close_gracefully().await;
                    return ControlEvent::Closed(CloseReason::Cancelled);
                }
                // Cancel-safe: the command moves into `outgoing` with no await in between, and
                // leaves it only after the send; a poll cancelled mid-send sends it again (at
                // least once; a repeated `device-revoke` is harmless).
                () = async {
                    if self.outgoing.is_none() {
                        match self.commands.recv().await {
                            Some(frame) => self.outgoing = Some(frame),
                            None => std::future::pending().await,
                        }
                    }
                } => {
                    if let Some(frame) = &self.outgoing {
                        if let Err(e) = self.ws.send(text_frame(frame)).await {
                            return ControlEvent::Closed(CloseReason::Transport(e.to_string()));
                        }
                        self.outgoing = None;
                    }
                }
                () = tokio::time::sleep_until(self.next_refresh), if self.fetch.is_none() => {
                    self.start_fetch();
                }
                fetched = async { self.fetch.as_mut().expect("guarded").await }, if self.fetch.is_some() => {
                    self.fetch = None;
                    if let Err(reason) = self.finish_refresh(fetched).await {
                        self.close_gracefully().await;
                        return ControlEvent::Closed(reason);
                    }
                }
                () = tokio::time::sleep_until(silence_at) => {
                    let _ = self.ws.close(None).await;
                    return ControlEvent::Closed(CloseReason::SilenceTimeout);
                }
                msg = self.ws.next() => {
                    self.last_rx = Instant::now();
                    match msg {
                        None => return ControlEvent::Closed(CloseReason::Transport("connection ended".into())),
                        Some(Err(e)) => return ControlEvent::Closed(CloseReason::Transport(e.to_string())),
                        Some(Ok(Message::Close(f))) => {
                            let (code, reason) = f.map_or((None, String::new()), |f| (Some(u16::from(f.code)), f.reason.to_string()));
                            return ControlEvent::Closed(CloseReason::Remote { code, reason });
                        }
                        Some(Ok(Message::Text(t))) => {
                            let Ok(v) = serde_json::from_str::<Value>(t.as_str()) else {
                                let _ = self.ws.close(None).await;
                                return ControlEvent::Closed(CloseReason::Transport("frame is not json".into()));
                            };
                            if v.get("type").and_then(Value::as_str) == Some("ping") {
                                if let Err(e) = self.ws.send(pong_for(&v)).await {
                                    return ControlEvent::Closed(CloseReason::Transport(e.to_string()));
                                }
                                continue;
                            }
                            return ControlEvent::Message(v);
                        }
                        Some(Ok(_)) => {}
                    }
                }
            }
        }
    }

    async fn close_gracefully(&mut self) {
        let frame = CloseFrame {
            code: CloseCode::Normal,
            reason: "host shutdown".into(),
        };
        let ws = &mut self.ws;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            let _ = ws.close(Some(frame)).await;
            while let Some(Ok(_)) = ws.next().await {}
        })
        .await;
    }

    /// Graceful shutdown independent of the cancellation token: close frame, brief drain.
    pub async fn shutdown(mut self) {
        self.close_gracefully().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::testkit::{
        Injected, config_with_extra_roots, new_ca, wss_server, wss_server_seen,
    };

    use crate::tls::testkit::TokenStub as NoTokens;

    /// A control session over a plain loopback socket, enough to call `attach_data`.
    async fn session(cell_url: String) -> ControlSession<NoTokens> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            std::future::pending::<()>().await;
        });
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
            .await
            .unwrap();
        wrap(ws, cell_url)
    }

    fn wrap(ws: Ws, cell_url: String) -> ControlSession<NoTokens> {
        let now = Instant::now();
        let (handle, commands) = ControlHandle::channel();
        ControlSession {
            ws,
            cell_url,
            provider: Arc::new(NoTokens),
            identity: TokenIdentity {
                sub: "s".into(),
                prof: "p".into(),
                org: None,
                exp: 0,
                iat: None,
            },
            cfg: ControlConfig::default(),
            cancel: CancellationToken::new(),
            active: ActiveInfo {
                generation: 1,
                lease_expires_at: 0,
                active_conn_ids: vec![],
                pending_conns: vec![],
            },
            resume: None,
            rebound: false,
            backlog: VecDeque::new(),
            handle,
            commands,
            outgoing: None,
            next_refresh: now,
            last_token_at: now,
            fetch: None,
            floor_warned_for: None,
            last_rx: now,
        }
    }

    async fn attach(s: &ControlSession<NoTokens>) -> RelayError {
        let end = Instant::now() + Duration::from_secs(5);
        s.attach_data("c1", "ticket", end, Duration::from_secs(5), None)
            .await
            .expect_err("no relay answers, so this always fails")
    }

    /// An attacher owns what it needs: it is `'static`, runs on another task while the session
    /// is polled, and stops when the session is cancelled.
    #[tokio::test]
    async fn a_data_attacher_runs_apart_from_its_session() {
        let s = session("http://127.0.0.1:1".into()).await;
        let attacher = s.data_attacher();
        let end = Instant::now() + Duration::from_secs(5);
        let failed = tokio::spawn({
            let attacher = attacher.clone();
            async move {
                attacher
                    .attach_data("c1", "ticket", end, Duration::from_secs(5), None)
                    .await
            }
        })
        .await
        .unwrap();
        assert!(matches!(failed, Err(RelayError::DataUpgrade)), "{failed:?}");
        s.cancel.cancel();
        let cancelled = attacher
            .attach_data("c1", "ticket", end, Duration::from_secs(5), None)
            .await;
        assert!(matches!(cancelled, Err(RelayError::Cancelled)));
    }

    async fn control(cell_url: String) -> RelayError {
        let host = HostIdentity::generate();
        let provider = Arc::new(NoTokens);
        connect(
            &host,
            &Assignment::new(cell_url, 1, "lease"),
            provider,
            &mut None,
            &ControlConfig::default(),
            &CancellationToken::new(),
        )
        .await
        .map(|_| ())
        .expect_err("no relay answers, so this always fails")
    }

    /// Waits (bounded) for the local server to record a completed TLS handshake and upgrade.
    async fn completed(seen: &std::sync::atomic::AtomicBool) -> bool {
        for _ in 0..100 {
            if seen.load(std::sync::atomic::Ordering::SeqCst) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// Both relay legs must dial through the shared connector: a private CA known only to the
    /// injected configuration is accepted on each, and the production configuration rejects it.
    #[tokio::test]
    async fn control_and_data_legs_use_the_shared_connector() {
        let ca = new_ca("Private Relay CA");
        let Some(config) = config_with_extra_roots(vec![ca.root()]) else {
            return;
        };
        let url = |port| format!("https://localhost:{port}");
        {
            let _trusted = Injected::new(Ok(config));
            let (port, seen) = wss_server_seen(&ca).await;
            let c = control(url(port)).await;
            assert!(completed(&seen).await, "control leg: no TLS upgrade ({c})");
            assert!(!matches!(c, RelayError::Dial(_)), "control leg: {c}");
            let (port, seen) = wss_server_seen(&ca).await;
            let s = session(url(port)).await;
            let d = attach(&s).await;
            assert!(completed(&seen).await, "data leg: no TLS upgrade ({d})");
            assert!(!matches!(d, RelayError::DataUpgrade), "data leg: {d}");
        }
        if crate::tls::client_config().is_err() {
            crate::tls::testkit::skip("rejection half: no platform verifier on this host");
            return;
        }
        let (port, seen) = wss_server_seen(&ca).await;
        let c = control(url(port)).await;
        assert!(
            matches!(&c, RelayError::CertificateRejected(m) if m.to_lowercase().contains("certificate")),
            "control leg: {c}"
        );
        let s = session(url(wss_server(&ca).await)).await;
        let d = attach(&s).await;
        assert!(
            matches!(&d, RelayError::DataCertificateRejected(m) if m.to_lowercase().contains("certificate")),
            "data leg: {d}"
        );
        assert!(!seen.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// A TLS configuration failure keeps its cause on both legs and is neither a dial nor an
    /// upgrade failure.
    #[tokio::test]
    async fn tls_configuration_failure_keeps_its_cause_on_both_legs() {
        let _broken = Injected::new(Err("no trust store".into()));
        let s = session("https://localhost:1".into()).await;
        let d = attach(&s).await;
        assert!(
            matches!(&d, RelayError::DataTrustStore(m) if m == "no trust store"),
            "{d}"
        );
        let c = control("https://localhost:1".into()).await;
        assert!(
            matches!(&c, RelayError::TrustStore(m) if m == "no trust store"),
            "{c}"
        );
        assert_eq!(
            c.to_string(),
            "relay TLS trust store unavailable: no trust store"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_upgrade_leaves_only_the_remaining_frame_budget() {
        let budget = Duration::from_millis(200);
        let wait = async |ms| {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(())
        };
        let confirm = async |()| wait(100).await;
        for invite in [None, Some(budget)] {
            let deadline = Instant::now() + budget;
            let config = if invite.is_some() { budget * 2 } else { budget };
            let (result, ()) = tokio::join!(
                data_phases(deadline, config, invite, budget, wait(150), confirm),
                tokio::time::advance(Duration::from_millis(150)),
            );
            match invite {
                None => assert!(matches!(result, Err(RelayError::HandshakeTimeout))),
                Some(ttl) => {
                    assert!(matches!(result, Err(RelayError::InviteExpired(d)) if d == ttl))
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn upgrade_timeout_names_its_limit() {
        let s = Duration::from_secs;
        let stalled = std::future::pending::<Result<(), RelayError>>;
        let confirm = async |()| Ok(());
        for (cap, limit, cause) in [(1, 1, "upgrade cap"), (3, 2, "overall budget")] {
            let end = Instant::now() + s(2);
            let result = data_phases(end, s(2), None, s(cap), stalled(), confirm).await;
            assert!(
                matches!(result, Err(RelayError::DataAttachTimeout(d, c)) if d == s(limit) && c == cause)
            );
        }
    }

    #[test]
    fn normal_close_is_not_a_relay_refusal() {
        use tokio_tungstenite::tungstenite::{
            protocol::CloseFrame, protocol::frame::coding::CloseCode,
        };
        let close = CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        };
        assert_eq!(
            peer_frame(Some(Ok(Message::Close(Some(close)))))
                .unwrap_err()
                .to_string(),
            "connection closed before the phone's first message (code Some(1000))"
        );
    }

    #[test]
    fn read_failure_is_not_a_relay_refusal() {
        use tokio_tungstenite::tungstenite::Error;
        let error = peer_frame(Some(Err(Error::ConnectionClosed))).unwrap_err();
        assert_eq!(
            error.to_string(),
            "connection lost before the phone's first message"
        );
    }

    #[test]
    fn successive_refreshes_each_one_second_shorter_warn_once() {
        let floor = Duration::from_secs(300);
        let s = Duration::from_secs;
        let mut warned = None;
        // no iat: each refreshed token arrives with a lifetime 1 s shorter than the last
        let emitted: Vec<bool> = (0..=6)
            .map(|i| note_floor_warning(&mut warned, s(60 - i), floor))
            .collect();
        // first refresh warns; 59..=57 s are within the 3 s (5%) tolerance of 60 s; 56 s is not
        assert_eq!(emitted, [true, false, false, false, true, false, false]);
        assert_eq!(warned, Some(s(56)));
        // a lifetime that fits the floor never warns and leaves the record alone
        assert!(!note_floor_warning(&mut warned, s(400), floor));
        assert_eq!(warned, Some(s(56)));
    }

    #[test]
    fn the_floor_warns_for_a_shorter_lifetime_only() {
        let floor = Duration::from_secs(30);
        let s = Duration::from_secs;
        // no warning when the floor fits inside the lifetime
        assert!(!floor_warning_due(s(60), floor, None));
        // first short token warns
        assert!(floor_warning_due(s(10), floor, None));
        // refreshed tokens of the same lifetime stay quiet
        assert!(!floor_warning_due(s(10), floor, Some(s(10))));
        // a longer (still short) token does not warn again
        assert!(!floor_warning_due(s(20), floor, Some(s(10))));
        // a genuinely shorter token warns again
        assert!(floor_warning_due(s(5), floor, Some(s(10))));
    }

    #[test]
    fn the_floor_does_not_warn_again_on_one_second_of_jitter() {
        let floor = Duration::from_secs(300);
        let s = Duration::from_secs;
        // a no-iat lifetime 1 s shorter is the same token class: quiet
        assert!(!floor_warning_due(s(59), floor, Some(s(60))));
        // exactly the tolerance (max(2 s, 5% of 60 s) = 3 s) is still quiet; beyond it warns
        assert!(!floor_warning_due(s(57), floor, Some(s(60))));
        assert!(floor_warning_due(s(56), floor, Some(s(60))));
        // the 2 s minimum for short lifetimes
        assert!(!floor_warning_due(s(8), floor, Some(s(10))));
        assert!(floor_warning_due(s(7), floor, Some(s(10))));
        // 5% wins for long lifetimes: 100 s warned, 96 s quiet (4 s < 5 s), 94 s warns
        assert!(!floor_warning_due(s(96), floor, Some(s(100))));
        assert!(floor_warning_due(s(94), floor, Some(s(100))));
        // a much shorter one warns
        assert!(floor_warning_due(s(10), floor, Some(s(60))));
    }

    /// A relay that reads one control frame, sends it to the test, then sends each of `replies`
    /// (a `$req` string is replaced by the frame's `reqId`).
    async fn relay_answering(
        replies: Vec<Value>,
    ) -> (
        ControlSession<NoTokens>,
        tokio::sync::oneshot::Receiver<Value>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (seen, frame) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let Some(Ok(Message::Text(text))) = ws.next().await else {
                return;
            };
            let sent: Value = serde_json::from_str(text.as_str()).unwrap();
            for mut reply in replies {
                if reply["reqId"] == "$req" {
                    reply["reqId"] = sent["reqId"].clone();
                }
                ws.send(text_frame(&reply)).await.unwrap();
            }
            let _ = seen.send(sent);
            std::future::pending::<()>().await;
        });
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
            .await
            .unwrap();
        (wrap(ws, "http://127.0.0.1:1".into()), frame)
    }

    const HASH: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[tokio::test]
    async fn a_resume_credential_install_sends_the_contract_message_and_waits_for_its_answer() {
        let (mut s, frame) = relay_answering(vec![
            json!({"type":"device-credential-installed", "reqId":"someone-else", "v":1}),
            json!({"type":"device-credential-installed", "reqId":"$req", "v":1}),
        ])
        .await;
        s.install_resume_credential("dev-1", HASH, Duration::from_secs(5))
            .await
            .unwrap();
        let sent = frame.await.unwrap();
        let (req, auth) = (sent["reqId"].as_str().unwrap(), &sent["authorization"]);
        assert_eq!(
            sent,
            json!({
                "type":"device-credential-install", "v":1, "reqId":req,
                "relayDeviceId":"dev-1", "newResumeTokenHash":HASH,
                "authorization":{"mode":"authenticated-direct", "directAuthId":auth["directAuthId"]},
            })
        );
        assert!(!req.is_empty() && auth["directAuthId"].as_str().is_some_and(|d| d != req));
    }

    #[tokio::test]
    async fn a_refused_or_unanswered_resume_credential_install_is_an_error() {
        let (mut s, _) = relay_answering(vec![
            json!({"type":"control-error", "reqId":"$req", "code":"invalid_direct_authorization"}),
        ])
        .await;
        let refused = s
            .install_resume_credential("dev-1", HASH, Duration::from_secs(5))
            .await;
        assert_eq!(
            refused,
            Err(InstallError::Refused(Some("invalid_direct_authorization")))
        );
        // A code outside the known static set is not echoed.
        let (mut s, _) = relay_answering(vec![
            json!({"type":"control-error", "reqId":"$req", "code":"secret-detail"}),
        ])
        .await;
        let unknown = s
            .install_resume_credential("dev-1", HASH, Duration::from_secs(5))
            .await;
        assert_eq!(unknown, Err(InstallError::Refused(None)));
        let (mut s, _) = relay_answering(vec![]).await;
        let silent = s
            .install_resume_credential("dev-1", HASH, Duration::from_millis(100))
            .await;
        assert_eq!(silent, Err(InstallError::Timeout));
    }

    #[tokio::test]
    async fn an_install_keeps_unrelated_frames_for_the_next_event() {
        let (mut s, _) = relay_answering(vec![
            json!({"type":"conn-open", "connId":"c1", "kind":"resume"}),
            json!({"type":"device-credential-installed", "reqId":"$req", "v":1}),
        ])
        .await;
        s.install_resume_credential("dev-1", HASH, Duration::from_secs(5))
            .await
            .unwrap();
        let ControlEvent::Message(kept) = s.next_event().await else {
            panic!("the interleaved conn-open was dropped");
        };
        assert_eq!(kept["type"], "conn-open");
        assert_eq!(kept["connId"], "c1");
    }

    #[tokio::test]
    async fn a_control_error_without_a_request_id_fails_the_install_at_once() {
        let (mut s, _) = relay_answering(vec![
            json!({"type":"control-error", "code":"unknown_control_message"}),
        ])
        .await;
        let started = Instant::now();
        let failed = s
            .install_resume_credential("dev-1", HASH, Duration::from_secs(30))
            .await;
        assert_eq!(
            failed,
            Err(InstallError::Refused(Some("unknown_control_message")))
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_command_taken_off_the_queue_survives_a_cancelled_poll() {
        let (mut s, frame) =
            relay_answering(vec![json!({"type":"device-revoked", "reqId":"$req"})]).await;
        // What a poll cancelled mid-send leaves behind: the command is in the slot, not queued.
        let lost = json!({"type":"device-revoke", "reqId":"r1", "relayDeviceId":"dev-1"});
        s.outgoing = Some(lost.clone());
        let ControlEvent::Message(answer) = s.next_event().await else {
            panic!("control closed");
        };
        assert_eq!(answer, json!({"type":"device-revoked", "reqId":"r1"}));
        assert_eq!(frame.await.unwrap(), lost);
        assert!(s.outgoing.is_none());
    }

    #[tokio::test]
    async fn a_handle_revokes_a_device_while_the_session_is_polled() {
        let (mut s, frame) =
            relay_answering(vec![json!({"type":"device-revoked", "reqId":"$req"})]).await;
        let handle = s.handle();
        let req = handle.revoke_device("dev-1").unwrap();
        let ControlEvent::Message(answer) = s.next_event().await else {
            panic!("control closed");
        };
        assert_eq!(answer, json!({"type":"device-revoked", "reqId":req}));
        assert_eq!(
            frame.await.unwrap(),
            json!({"type":"device-revoke", "reqId":req, "relayDeviceId":"dev-1"})
        );
    }

    #[test]
    fn confirm_resume_queues_the_exact_frame_and_none_once_the_session_is_gone() {
        let (handle, mut queue) = ControlHandle::channel();
        let req = handle.confirm_resume("conn-1").unwrap();
        assert_eq!(
            queue.try_recv().unwrap(),
            json!({"type":"device-resume-confirm", "v":1, "reqId":req, "basisConnId":"conn-1"})
        );
        // Each request has its own ID.
        assert_ne!(handle.confirm_resume("conn-1").unwrap(), req);
        // After shutdown the session's queue is gone: nothing is queued and the caller is told.
        drop(queue);
        assert_eq!(handle.confirm_resume("conn-1"), None);
    }

    #[tokio::test]
    async fn a_handle_confirms_a_resume_connection_while_the_session_is_polled() {
        let (mut s, frame) = relay_answering(vec![
            json!({"type":"device-resume-confirmed", "reqId":"$req", "renewed":true}),
        ])
        .await;
        let req = s.handle().confirm_resume("conn-1").unwrap();
        let ControlEvent::Message(answer) = s.next_event().await else {
            panic!("control closed");
        };
        assert_eq!(
            answer,
            json!({"type":"device-resume-confirmed", "reqId":req, "renewed":true})
        );
        assert_eq!(
            frame.await.unwrap(),
            json!({"type":"device-resume-confirm", "v":1, "reqId":req, "basisConnId":"conn-1"})
        );
    }
}
