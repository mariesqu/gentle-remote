//! One outbound pairing attempt. Dropping it drops the control socket.
use std::{sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_pairing::RelayOffer;
use gentle_remote_relay::{
    BackoffConfig, ControlConfig, ControlEvent, ControlSession, DataSocket, HostIdentity,
    TokenProvider, assign, connect, http_client,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

pub async fn begin<P: TokenProvider>(
    director: &str,
    host: &HostIdentity,
    provider: Arc<P>,
    cfg: &ControlConfig,
) -> Result<(ControlSession<P>, RelayOffer), &'static str> {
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
        next_message(&mut session, "invite-created", Some(&request)).await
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
    ))
}

pub async fn attach<P: TokenProvider>(
    session: &mut ControlSession<P>,
    lifetime: Duration,
) -> Result<DataSocket, &'static str> {
    tokio::time::timeout(lifetime, async {
        let open = next_message(session, "conn-open", None).await?;
        session
            .attach_data(
                open["connId"].as_str().ok_or("invalid relay connection")?,
                open["connTicket"]
                    .as_str()
                    .ok_or("invalid relay connection")?,
            )
            .await
            .map_err(|_| "relay data attachment failed")
    })
    .await
    .map_err(|_| "pairing invite expired")?
}

async fn next_message<P: TokenProvider>(
    session: &mut ControlSession<P>,
    kind: &str,
    request: Option<&str>,
) -> Result<Value, &'static str> {
    loop {
        match session.next_event().await {
            ControlEvent::Message(v) if request.is_none_or(|id| v["reqId"] == id) => {
                if v["type"] == kind {
                    return Ok(v);
                }
                if v["type"] == "control-error" {
                    return Err("relay rejected pairing request");
                }
            }
            ControlEvent::Closed(_) => return Err("relay control connection closed"),
            _ => {}
        }
    }
}
