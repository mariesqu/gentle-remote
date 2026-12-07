//! One outbound pairing attempt. Dropping it drops the control socket.
use std::{io, process::ExitCode, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_pairing::RelayOffer;
use gentle_remote_relay::{
    BackoffConfig, ControlConfig, ControlEvent, ControlSession, HostIdentity, RelayError,
    TokenProvider, assign, connect, control::Splice, http_client,
};
use serde_json::{Value, json};
use tokio::time::{Instant, timeout_at};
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
        .map_err(|_| "relay control connection failed")?;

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

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn attach<P: TokenProvider>(
    session: &mut ControlSession<P>,
    lifetime: Duration,
    device: &str,
    handshake_timeout: Duration,
) -> Result<Splice, String> {
    let expiry = Instant::now() + lifetime;
    let open = timeout_at(expiry, next_message(session, "conn-open", device))
        .await
        .map_err(|_| "pairing invite expired")??;
    let deadline = expiry.min(Instant::now() + handshake_timeout);
    session
            .attach_data(
                open["connId"].as_str().ok_or("invalid relay connection")?,
                open["connTicket"]
                    .as_str()
                    .ok_or("invalid relay connection")?,
                deadline,
                handshake_timeout,
            )
            .await
            .map_err(|error| match error {
                RelayError::HandshakeTimeout => format!(
                    "phone connected but did not start the secure handshake within {handshake_timeout:?}"
                ),
                _ => error.to_string(),
            })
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
fn only_this_invites_open_matches() {
    let open = |device| json!({"type":"conn-open", "kind":"invite", "relayDeviceId":device});
    assert!(!matches_message(&open("other"), "conn-open", "ours"));
    assert!(matches_message(&open("ours"), "conn-open", "ours"));
}
pub async fn display(write: impl FnOnce() -> io::Result<()> + Send + 'static) -> io::Result<()> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || tx.send(write()));
    rx.await.map_err(io::Error::other)?
}
pub async fn cancel<P: TokenProvider>(session: Option<ControlSession<P>>) -> ExitCode {
    if let Some(session) = session {
        session.shutdown().await;
    }
    ExitCode::from(130)
}
