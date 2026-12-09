//! One outbound pairing attempt. Dropping it drops the control socket.
use std::{future::Future, io, process::ExitCode, sync::Arc, thread::JoinHandle, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_pairing::RelayOffer;
use gentle_remote_relay::{
    BackoffConfig, ControlConfig, ControlEvent, ControlSession, HostIdentity, RelayError,
    TokenProvider, assign, connect, control::Splice, http_client,
};
use serde_json::{Value, json};
use tokio::{
    sync::oneshot,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

pub async fn begin<P: TokenProvider>(
    director: &str,
    host: &HostIdentity,
    provider: Arc<P>,
    cfg: &ControlConfig,
) -> Result<(ControlSession<P>, RelayOffer, String), &'static str> {
    let cancel = CancellationToken::new();
    let assignment = assign(
        &http_client(),
        director,
        provider.as_ref(),
        host.relay_host_id(),
        false,
        &BackoffConfig::default(),
        &cfg.transport,
        &cancel,
    )
    .await
    .map_err(|_| "relay assignment failed")?;
    let mut session = connect(host, &assignment, provider, &mut None, cfg, &cancel)
        .await
        .map_err(|e| control_failure(&e))?;

    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| "randomness unavailable")?;
    let request = URL_SAFE_NO_PAD.encode(nonce);
    let invite = tokio::time::timeout(cfg.handshake_timeout, async {
        session
            .send(&json!({"type":"invite-create", "reqId":request, "relayDeviceId":request}))
            .await
            .map_err(|_| "relay invite request failed")?;
        next_message(&mut session, "invite-created", &request).await
    })
    .await
    .map_err(|_| "relay invite request timed out")??;
    let expires = invite["expiresAt"].as_u64().ok_or("invalid relay invite")?;
    let token = invite["inviteToken"]
        .as_str()
        .ok_or("invalid relay invite")?;
    Ok((
        session,
        RelayOffer::new(
            director.to_owned(),
            assignment.cell_url,
            assignment.assignment_epoch,
            host.relay_host_id().to_owned(),
            token.to_owned(),
            expires,
        ),
        request,
    ))
}

/// A fixed message for a failed control connection; never formats peer detail.
pub(crate) fn control_failure(error: &RelayError) -> &'static str {
    match error {
        _ if error.likely_proxy_block() => match error {
            RelayError::HttpAnswer { status: 407, .. } | RelayError::AssignProxyBlock(407) => {
                "relay control connection failed: the relay URL answered with HTTP 407 and an HTML page, which usually means a proxy or firewall blocked it (see Troubleshooting in docs/runbooks/pair.md)"
            }
            _ => {
                "relay control connection failed: the relay URL answered with HTTP 403 and an HTML page, which usually means a proxy or firewall blocked it (see Troubleshooting in docs/runbooks/pair.md)"
            }
        },
        RelayError::HttpAnswer { .. } => {
            "relay control connection failed: the relay URL answered with an unexpected HTTP status instead of the relay"
        }
        _ => "relay control connection failed",
    }
}

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn attach<P: TokenProvider>(
    session: &mut ControlSession<P>,
    expiry: Instant,
    device: &str,
    handshake_timeout: Duration,
) -> Result<Splice, String> {
    let lifetime = expiry.saturating_duration_since(Instant::now());
    let open = timeout_at(expiry, next_message(session, "conn-open", device))
        .await
        .map_err(|_| RelayError::InviteExpired(lifetime).to_string())??;
    let now = Instant::now();
    let deadline = expiry.min(now + handshake_timeout);
    let invite = (deadline == expiry).then(|| expiry.saturating_duration_since(now));
    session
            .attach_data(
                open["connId"].as_str().ok_or("invalid relay connection")?,
                open["connTicket"]
                    .as_str()
                    .ok_or("invalid relay connection")?,
                deadline,
                handshake_timeout,
                invite,
            )
            .await
            .map_err(|error| match error {
                RelayError::HandshakeTimeout => format!(
                    "phone connected but did not start the secure handshake within {handshake_timeout:?}"
                ),
                _ => error.to_string(),
            })
}

/// Keep the relay control leg alive for work that is waiting on the attached data leg.
pub async fn with_live_control<P: TokenProvider, T, E: From<&'static str>>(
    session: &mut ControlSession<P>,
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    tokio::select! {
        biased;
        () = async {
            while let ControlEvent::Message(_) = session.next_event().await {}
        } => Err("relay control connection lost during pairing".into()),
        result = work => result,
    }
}

async fn next_message<P: TokenProvider>(
    session: &mut ControlSession<P>,
    kind: &str,
    request: &str,
) -> Result<Value, &'static str> {
    loop {
        match session.next_event().await {
            ControlEvent::Message(v) => {
                if matches_message(&v, kind, request) {
                    return Ok(v);
                }
                if v["type"] == "control-error" && v["reqId"] == request {
                    return Err("relay rejected pairing request");
                }
            }
            ControlEvent::Closed(_) => return Err("relay control connection closed"),
        }
    }
}

fn matches_message(v: &Value, kind: &str, correlation: &str) -> bool {
    v["type"] == kind
        && if kind == "conn-open" {
            v["kind"] == "invite" && v["relayDeviceId"] == correlation
        } else {
            v["reqId"] == correlation
        }
}

#[test]
fn proxy_blocks_get_a_plain_message_and_never_peer_detail() {
    let answer = |status, html| RelayError::HttpAnswer { status, html };
    let blocked = control_failure(&answer(403, true));
    assert_eq!(
        blocked,
        "relay control connection failed: the relay URL answered with HTTP 403 and an HTML page, which usually means a proxy or firewall blocked it (see Troubleshooting in docs/runbooks/pair.md)"
    );
    assert!(control_failure(&answer(407, true)).contains("HTTP 407 and an HTML page"));
    let other = control_failure(&answer(503, false));
    assert_eq!(
        other,
        "relay control connection failed: the relay URL answered with an unexpected HTTP status instead of the relay"
    );
    assert_eq!(control_failure(&answer(403, false)), other);
    assert_eq!(
        control_failure(&RelayError::Dial("secret.example".into())),
        "relay control connection failed"
    );
}

#[test]
fn only_this_invites_open_matches() {
    let open = |device| json!({"type":"conn-open", "kind":"invite", "relayDeviceId":device});
    assert!(!matches_message(&open("other"), "conn-open", "ours"));
    assert!(matches_message(&open("ours"), "conn-open", "ours"));
}
pub async fn display(write: impl FnOnce() -> io::Result<()> + Send + 'static) -> io::Result<()> {
    output_thread(write).1.await.map_err(io::Error::other)?
}
type OutputThread = (JoinHandle<()>, oneshot::Receiver<io::Result<()>>);
pub fn output_thread(write: impl FnOnce() -> io::Result<()> + Send + 'static) -> OutputThread {
    let (tx, rx) = oneshot::channel();
    let thread = std::thread::spawn(move || drop(tx.send(write())));
    (thread, rx)
}
pub async fn cancel<P: TokenProvider>(session: Option<ControlSession<P>>) -> ExitCode {
    if let Some(session) = session {
        session.shutdown().await;
    }
    ExitCode::from(130)
}
