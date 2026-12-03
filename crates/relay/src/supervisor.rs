//! Reconnect loop: assign → control session → events, with backoff and in-memory rebind.
use std::sync::Arc;

use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    RelayError,
    assign::{assign, http_client},
    backoff::{BackoffConfig, backoff_delay},
    control::{CloseReason, ControlConfig, ControlEvent, ResumeState, connect},
    identity::{HostIdentity, TokenProvider},
    random_unit, sleep_or_cancel,
};

#[derive(Debug, Clone)]
pub struct HostConfig {
    /// The director/relay origin that `/v1/assign` is called on (no trailing slash).
    pub director_origin: String,
    pub control: ControlConfig,
    pub backoff: BackoffConfig,
}

/// What the supervisor reports to the layer above (the data-leg manager in T5).
#[derive(Debug)]
pub enum HostEvent {
    /// A control session became active. `rebound` is true when the relay accepted our rebind.
    Active {
        generation: u64,
        rebound: bool,
        active_conn_ids: Vec<String>,
        pending_conns: Vec<Value>,
    },
    /// A non-heartbeat control frame.
    Message(Value),
    /// The session ended; a reconnect follows unless the host was cancelled.
    Disconnected(CloseReason),
}

/// Runs until `cancel` fires (then returns `Ok` after a graceful close) or the event receiver is
/// dropped. Failures are retried with jittered backoff; `Err` is returned only for conditions
/// that retrying cannot fix.
pub async fn run_host<P: TokenProvider>(
    cfg: HostConfig,
    host: Arc<HostIdentity>,
    provider: Arc<P>,
    events: mpsc::Sender<HostEvent>,
    cancel: CancellationToken,
) -> Result<(), RelayError> {
    let http = http_client();
    let mut resume: Option<ResumeState> = None; // memory only, same process lifetime
    let mut ever_connected = false;
    let mut failures: u32 = 0;
    loop {
        let attempt = async {
            let a = assign(
                &http,
                &cfg.director_origin,
                provider.as_ref(),
                host.relay_host_id(),
                ever_connected,
                &cfg.backoff,
                &cancel,
            )
            .await?;
            connect(
                &host,
                &a,
                Arc::clone(&provider),
                resume.take(),
                &cfg.control,
                &cancel,
            )
            .await
        };
        let mut session = match attempt.await {
            Ok(v) => v,
            Err(RelayError::Cancelled) => return Ok(()),
            Err(e) => {
                tracing::warn!(error = %e, failures, "relay connect failed; backing off");
                let wait = backoff_delay(&cfg.backoff, failures, random_unit());
                failures = failures.saturating_add(1);
                if sleep_or_cancel(wait, &cancel).await.is_err() {
                    return Ok(());
                }
                continue;
            }
        };
        failures = 0;
        ever_connected = true;
        let a = session.active().clone();
        let rebound = session.rebound();
        let active = HostEvent::Active {
            generation: a.generation,
            rebound,
            active_conn_ids: a.active_conn_ids,
            pending_conns: a.pending_conns,
        };
        if events.send(active).await.is_err() {
            session.shutdown().await;
            return Ok(());
        }
        loop {
            match session.next_event().await {
                ControlEvent::Message(v) => {
                    if events.send(HostEvent::Message(v)).await.is_err() {
                        session.shutdown().await;
                        return Ok(());
                    }
                }
                ControlEvent::Closed(reason) => {
                    resume = session.take_resume_state();
                    let cancelled = reason == CloseReason::Cancelled;
                    let _ = events.send(HostEvent::Disconnected(reason)).await;
                    if cancelled {
                        return Ok(());
                    }
                    break;
                }
            }
        }
        if sleep_or_cancel(backoff_delay(&cfg.backoff, 0, random_unit()), &cancel)
            .await
            .is_err()
        {
            return Ok(());
        }
    }
}
