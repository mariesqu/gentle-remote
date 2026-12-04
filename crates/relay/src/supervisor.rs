//! Reconnect loop: assign → control session → events, with backoff and in-memory rebind.
//!
//! The session task never waits for the consumer: events go into a bounded outbox (oldest
//! non-critical `Message` dropped when full) that a separate task forwards to the receiver, so
//! pings keep being answered while the receiver is slow.
use std::{
    collections::VecDeque,
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::Value;
use tokio::{sync::Notify, sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

use crate::{
    RelayError,
    assign::{assign, http_client},
    backoff::{BackoffConfig, backoff_delay},
    control::{CloseReason, ControlConfig, ControlEvent, ResumeState, connect, frame_type},
    identity::{HostIdentity, TokenProvider},
    origin::check_origin,
    random_unit, sleep_or_cancel,
};

#[derive(Debug, Clone)]
pub struct HostConfig {
    /// The director/relay origin that `/v1/assign` is called on (no trailing slash).
    pub director_origin: String,
    pub control: ControlConfig,
    pub backoff: BackoffConfig,
    /// A session that ends sooner than this after becoming active counts as a flap: reconnect
    /// backoff grows exponentially across consecutive flaps.
    pub min_stable_session: Duration,
    /// Consecutive identical permanent failures after which `run_host` gives up with `Err`.
    pub max_permanent_failures: u32,
    /// Events buffered for a slow receiver; beyond this the oldest `Message` is dropped.
    pub event_queue_capacity: usize,
}

impl HostConfig {
    /// Defaults for everything but the director origin (no trailing slash).
    pub fn new(director_origin: impl Into<String>) -> Self {
        Self {
            director_origin: director_origin.into(),
            control: ControlConfig::default(),
            backoff: BackoffConfig::default(),
            min_stable_session: Duration::from_secs(30),
            max_permanent_failures: 5,
            event_queue_capacity: 256,
        }
    }
}

/// What the supervisor reports to the layer above (the data-leg manager in T5).
pub enum HostEvent {
    /// A control session became active. `rebound` is true when the relay accepted our rebind.
    /// `pending_conns` entries carry connection tickets: `Debug` prints only counts.
    Active {
        generation: u64,
        rebound: bool,
        active_conn_ids: Vec<String>,
        pending_conns: Vec<Value>,
    },
    /// A non-heartbeat control frame. `Debug` prints only its `type`.
    Message(Value),
    /// The session ended; a reconnect follows unless the host was cancelled.
    Disconnected(CloseReason),
    /// A failure that retrying cannot fix (`kind` is a stable label, see
    /// [`RelayError::permanent_kind`]). After `max_permanent_failures` identical occurrences in a
    /// row `run_host` returns `Err`.
    PermanentFailure {
        kind: &'static str,
        error: String,
        occurrences: u32,
    },
}

impl fmt::Debug for HostEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active {
                generation,
                rebound,
                active_conn_ids,
                pending_conns,
            } => f
                .debug_struct("Active")
                .field("generation", generation)
                .field("rebound", rebound)
                .field("active_conns", &active_conn_ids.len())
                .field("pending_conns", &pending_conns.len())
                .finish(),
            Self::Message(v) => f.debug_tuple("Message").field(&frame_type(v)).finish(),
            Self::Disconnected(r) => f.debug_tuple("Disconnected").field(r).finish(),
            Self::PermanentFailure {
                kind,
                error,
                occurrences,
            } => f
                .debug_struct("PermanentFailure")
                .field("kind", kind)
                .field("error", error)
                .field("occurrences", occurrences)
                .finish(),
        }
    }
}

/// Bounded hand-off between the session and the (possibly slow) receiver.
struct Outbox {
    queue: Mutex<(VecDeque<HostEvent>, bool)>, // (events, closed)
    notify: Notify,
    capacity: usize,
}

impl Outbox {
    fn new(capacity: usize) -> Self {
        Self {
            queue: Mutex::default(),
            notify: Notify::new(),
            capacity: capacity.max(1),
        }
    }

    /// Never blocks. Only `Message` is droppable: at capacity the oldest queued `Message` goes
    /// (or the new one when only critical events are queued).
    fn push(&self, ev: HostEvent) {
        {
            let mut g = self.queue.lock().expect("outbox lock");
            if g.1 {
                return;
            }
            if matches!(ev, HostEvent::Message(_)) && g.0.len() >= self.capacity {
                tracing::warn!("event queue full; dropping the oldest control message");
                match g.0.iter().position(|e| matches!(e, HostEvent::Message(_))) {
                    Some(i) => {
                        g.0.remove(i);
                    }
                    None => return,
                }
            }
            g.0.push_back(ev);
        }
        self.notify.notify_one();
    }

    /// No more events will be accepted; queued ones are still delivered.
    fn close(&self) {
        self.queue.lock().expect("outbox lock").1 = true;
        self.notify.notify_one();
    }

    async fn pop(&self) -> Option<HostEvent> {
        loop {
            {
                let mut g = self.queue.lock().expect("outbox lock");
                if let Some(ev) = g.0.pop_front() {
                    return Some(ev);
                }
                if g.1 {
                    return None;
                }
            }
            self.notify.notified().await;
        }
    }
}

async fn forward(outbox: Arc<Outbox>, events: mpsc::Sender<HostEvent>, stop: CancellationToken) {
    while let Some(ev) = outbox.pop().await {
        if events.send(ev).await.is_err() {
            // The receiver is gone: nothing left to report to, stop the host.
            outbox.close();
            stop.cancel();
            return;
        }
    }
}

/// Runs until `cancel` fires (then returns `Ok` after a graceful close) or the event receiver is
/// dropped. Transient failures are retried with jittered backoff. `Err` is returned only for
/// conditions that retrying cannot fix: the same permanent failure (see
/// [`RelayError::permanent_kind`]) `max_permanent_failures` times in a row, each reported first as
/// [`HostEvent::PermanentFailure`], or an insecure director origin (reported once).
pub async fn run_host<P: TokenProvider>(
    cfg: HostConfig,
    host: Arc<HostIdentity>,
    provider: Arc<P>,
    events: mpsc::Sender<HostEvent>,
    cancel: CancellationToken,
) -> Result<(), RelayError> {
    let stop = cancel.child_token();
    let outbox = Arc::new(Outbox::new(cfg.event_queue_capacity));
    let mut forwarder = tokio::spawn(forward(Arc::clone(&outbox), events, stop.clone()));
    let result = supervise(&cfg, &host, &provider, &outbox, &stop).await;
    outbox.close();
    // Deliver what is queued (the final Disconnected / PermanentFailure), but never hang on a
    // receiver that stopped reading.
    if tokio::time::timeout(Duration::from_secs(2), &mut forwarder)
        .await
        .is_err()
    {
        forwarder.abort();
    }
    result
}

async fn supervise<P: TokenProvider>(
    cfg: &HostConfig,
    host: &Arc<HostIdentity>,
    provider: &Arc<P>,
    outbox: &Outbox,
    cancel: &CancellationToken,
) -> Result<(), RelayError> {
    if let Err(e) = check_origin(&cfg.director_origin, &cfg.control.transport) {
        if let Some(kind) = e.permanent_kind() {
            outbox.push(HostEvent::PermanentFailure {
                kind,
                error: e.to_string(),
                occurrences: 1,
            });
        }
        return Err(e);
    }
    let http = http_client();
    let mut resume: Option<ResumeState> = None; // memory only, same process lifetime
    let mut ever_connected = false;
    let mut failures: u32 = 0; // consecutive failed connects (backoff exponent)
    let mut flaps: u32 = 0; // consecutive sessions that ended soon after becoming active
    let mut permanent: Option<(&'static str, u32)> = None;
    loop {
        let attempt = async {
            let a = assign(
                &http,
                &cfg.director_origin,
                provider.as_ref(),
                host.relay_host_id(),
                ever_connected,
                &cfg.backoff,
                &cfg.control.transport,
                cancel,
            )
            .await?;
            connect(
                host,
                &a,
                Arc::clone(provider),
                &mut resume,
                &cfg.control,
                cancel,
            )
            .await
        };
        let mut session = match attempt.await {
            Ok(v) => v,
            Err(RelayError::Cancelled) => return Ok(()),
            Err(e) => {
                if let Some(kind) = e.permanent_kind() {
                    let occurrences = match permanent {
                        Some((k, n)) if k == kind => n.saturating_add(1),
                        _ => 1,
                    };
                    permanent = Some((kind, occurrences));
                    outbox.push(HostEvent::PermanentFailure {
                        kind,
                        error: e.to_string(),
                        occurrences,
                    });
                    if occurrences >= cfg.max_permanent_failures {
                        tracing::error!(kind, occurrences, "permanent relay failure; giving up");
                        return Err(e);
                    }
                } else {
                    permanent = None;
                }
                tracing::warn!(error = %e, failures, "relay connect failed; backing off");
                let wait = backoff_delay(&cfg.backoff, failures, random_unit());
                failures = failures.saturating_add(1);
                if sleep_or_cancel(wait, cancel).await.is_err() {
                    return Ok(());
                }
                continue;
            }
        };
        failures = 0;
        permanent = None;
        ever_connected = true;
        let active_since = Instant::now();
        let a = session.active().clone();
        outbox.push(HostEvent::Active {
            generation: a.generation,
            rebound: session.rebound(),
            active_conn_ids: a.active_conn_ids,
            pending_conns: a.pending_conns,
        });
        loop {
            match session.next_event().await {
                ControlEvent::Message(v) => outbox.push(HostEvent::Message(v)),
                ControlEvent::Closed(reason) => {
                    resume = session.take_resume_state();
                    let cancelled = reason == CloseReason::Cancelled;
                    outbox.push(HostEvent::Disconnected(reason));
                    if cancelled {
                        return Ok(());
                    }
                    break;
                }
            }
        }
        // Back off harder for sessions that keep dropping right after they became active.
        let exponent = if active_since.elapsed() < cfg.min_stable_session {
            let e = flaps;
            flaps = flaps.saturating_add(1);
            e
        } else {
            flaps = 0;
            0
        };
        if sleep_or_cancel(backoff_delay(&cfg.backoff, exponent, random_unit()), cancel)
            .await
            .is_err()
        {
            return Ok(());
        }
    }
}
