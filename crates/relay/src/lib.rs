//! Host control client for the pinned Orca relay (EPIC-2, S7/S8).
//!
//! Flow: [`assign::assign`] (`POST /v1/assign`, backoff on 503/429) → [`control::connect`]
//! (`/v1/host/control`: `host-hello`, host proof, `host-hello-ack`) → a [`control::ControlSession`]
//! that answers heartbeats, refreshes authorization 60–120 s before `exp` and surfaces every other
//! frame. [`supervisor::run_host`] chains these with reconnect, backoff and in-memory rebind.
//!
//! Rules enforced here (see the host-foundation spec, S7/S8):
//! * `relayOrigin` is compared by exact bytes against the `cellUrl` that was dialled; never normalized.
//! * `controlResumeSecret` and the generation live in memory only ([`control::ResumeState`] has no
//!   serialization), are sent only to rebind, and are dropped for a plain hello when the relay refuses.
//! * Fresh token per dial; refresh keeps identical identity claims.
//! * Tokens, leases, resume values, keys and connection tickets are never logged and are redacted
//!   in `Debug`.
//! * Origins are `https://` only; plain `http://` to a loopback host needs the explicit
//!   [`TransportPolicy::allow_insecure_loopback`] test option. Every token fetch is bounded by a
//!   timeout and cancellable. Resume state is bound to the cell that issued it.
//! * Permanent failures (assign 401/403, origin mismatch, clock skew, malformed token, insecure
//!   origin) are reported as [`HostEvent::PermanentFailure`] and end `run_host` with `Err` after a
//!   bounded number of identical occurrences (clock skew and malformed tokens: after persisting for
//!   `HostConfig::time_based_failure_window`, so a transient boot-time skew self-heals; any rejected
//!   director origin: at once, kind `invalid-origin`); everything else is retried with backoff.
//! * A rebind that fails `HostConfig::max_rebind_attempts` times without a refusal is abandoned for
//!   a plain hello. Events for a slow receiver are bounded: overflow is announced by
//!   [`HostEvent::Dropped`]. Token fetches for refreshes run beside the socket, never blocking pongs.
//!
//! Integration tests against the real relay live in `crates/relay-it`. Callers receive raw
//! `conn-open` messages and attach outbound using [`ControlSession::attach_data`].

pub mod assign;
pub mod backoff;
pub mod control;
pub mod identity;
pub mod origin;
pub mod proof;
pub mod supervisor;
mod tls;

pub use assign::{Assignment, assign, http_client};
pub use backoff::BackoffConfig;
pub use control::{
    ActiveInfo, CloseReason, ControlConfig, ControlEvent, ControlHandle, ControlSession,
    DataAttacher, DataSocket, InstallError, ResumeState, connect,
};
pub use identity::{HostIdentity, TokenError, TokenIdentity, TokenProvider};
pub use origin::TransportPolicy;
pub use proof::ProofError;
pub use supervisor::{HostConfig, HostEvent, run_host};

use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

/// A secret string whose `Debug` never prints its value.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    /// The only way to read the value; call sites are the wire encoders.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("assign rejected with HTTP {0}")]
    AssignStatus(u16),
    /// `/v1/assign` was answered with 403 or 407 and an HTML page: most likely a proxy or
    /// firewall, not the director. Never carries the body. A 403 stays as permanent as
    /// [`Self::AssignStatus`] `(403)`.
    #[error("assign answered HTTP {0} with an HTML page")]
    AssignProxyBlock(u16),
    #[error("assign still rate limited after {0} attempts")]
    AssignExhausted(u32),
    #[error("invalid assign response: {0}")]
    AssignResponse(&'static str),
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("refusing insecure origin {0} (https is required)")]
    InsecureOrigin(String),
    #[error("malformed token: {0}")]
    MalformedToken(String),
    #[error("transport error: {0}")]
    Transport(String),
    /// The control socket could not be opened (DNS, TCP, TLS, WebSocket upgrade, or a timeout
    /// before the upgrade finished): the host hello was never sent.
    #[error("could not open the control socket: {0}")]
    Dial(String),
    /// The control upgrade was answered with a plain HTTP response instead of `101`. Carries the
    /// status and whether the body was HTML, never the body itself.
    #[error("relay answered HTTP {status}{}", if *.html { " with an HTML page" } else { "" })]
    HttpAnswer { status: u16, html: bool },
    /// The TLS configuration (OS trust store) could not be built; nothing was dialled.
    #[error("relay TLS trust store unavailable: {0}")]
    TrustStore(String),
    /// The relay's certificate failed verification against the OS trust store.
    #[error("relay certificate rejected: {0}")]
    CertificateRejected(String),
    /// Data leg: the trust store failed AFTER the control hello, on an established session.
    #[error("relay data leg: TLS trust store unavailable: {0}")]
    DataTrustStore(String),
    /// Data leg: the relay's certificate was rejected AFTER the control hello.
    #[error("relay data leg: certificate rejected: {0}")]
    DataCertificateRejected(String),
    #[error(transparent)]
    Proof(#[from] ProofError),
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    #[error("relay closed the socket during the handshake (code {0:?})")]
    ClosedInHandshake(Option<u16>),
    #[error("handshake timed out")]
    HandshakeTimeout,
    #[error("could not upgrade relay data socket")]
    DataUpgrade,
    #[error("relay data attachment timed out after {0:?} ({1})")]
    DataAttachTimeout(std::time::Duration, &'static str),
    #[error("pairing invite expired after {0:?}; scan a fresh code")]
    InviteExpired(std::time::Duration),
    #[error("connection lost before the phone's first message")]
    AttachInterrupted,
    #[error("relay rejected data socket after upgrade")]
    RejectedAfterUpgrade,
    #[error("connection closed before the phone's first message (code {code:?})")]
    AttachClosed { code: Option<u16> },
    #[error("cancelled")]
    Cancelled,
}

impl RelayError {
    /// Whether a connect failing with this error got as far as the relay seeing our hello (or
    /// the handshake stalling there). Dial-level failures (including control-leg TLS failures),
    /// token trouble and cancellation say nothing about whether the relay would accept a rebind.
    /// The data-leg variants occur on an established session, so the hello was sent: `true`.
    pub fn reached_relay(&self) -> bool {
        !matches!(
            self,
            Self::Dial(_)
                | Self::HttpAnswer { .. }
                | Self::TrustStore(_)
                | Self::CertificateRejected(_)
                | Self::Token(_)
                | Self::MalformedToken(_)
                | Self::InsecureOrigin(_)
                | Self::Cancelled
                | Self::AssignStatus(_)
                | Self::AssignProxyBlock(_)
                | Self::AssignExhausted(_)
                | Self::AssignResponse(_)
        )
    }

    /// Whether an intermediary (proxy or firewall) most likely answered instead of the relay:
    /// HTTP 403 or 407 with an HTML page.
    pub fn likely_proxy_block(&self) -> bool {
        matches!(
            self,
            Self::HttpAnswer {
                status: 403 | 407,
                html: true
            } | Self::AssignProxyBlock(_)
        )
    }

    /// A stable label when retrying cannot fix this failure (the host is unauthorized, the relay
    /// claims another origin, the clock is off, the token is malformed, or the origin is insecure).
    pub fn permanent_kind(&self) -> Option<&'static str> {
        match self {
            Self::AssignStatus(401 | 403) | Self::AssignProxyBlock(403) => {
                Some("assign-unauthorized")
            }
            Self::Proof(ProofError::Transcript(f)) if f.iter().any(|n| n == "relayOrigin") => {
                Some("origin-mismatch")
            }
            Self::Proof(ProofError::ClockSkew { .. }) => Some("clock-skew"),
            Self::MalformedToken(_) => Some("malformed-token"),
            Self::InsecureOrigin(_) => Some("insecure-origin"),
            _ => None,
        }
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub(crate) fn random_unit() -> f64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("system randomness");
    (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

/// Sleeps for `d` unless cancelled first.
pub(crate) async fn sleep_or_cancel(
    d: std::time::Duration,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<(), RelayError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(RelayError::Cancelled),
        () = tokio::time::sleep(d) => Ok(()),
    }
}
