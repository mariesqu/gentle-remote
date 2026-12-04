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
    /// Consecutive identical permanent failures (assign 401/403, origin mismatch) after which
    /// `run_host` gives up with `Err`. Clock-dependent kinds (`clock-skew`, `malformed-token`)
    /// use `time_based_failure_window` instead so a transient boot-time skew can heal.
    pub max_permanent_failures: u32,
    /// Events buffered for a slow receiver; beyond this the oldest `Message` (then the oldest
    /// `Active`/`Disconnected`) is dropped and announced by [`HostEvent::Dropped`].
    pub event_queue_capacity: usize,
    /// Consecutive failed rebind attempts (no refusal) after which the resume state is dropped and a plain hello is sent.
    pub max_rebind_attempts: u32,
    /// Same-kind clock-dependent failure persisting this long ends `run_host`.
    pub time_based_failure_window: Duration,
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
            max_rebind_attempts: 2,
            time_based_failure_window: Duration::from_secs(300),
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
    /// `count` events were dropped from the full queue at this point in the stream (the receiver
    /// was too slow). Treat it as "resynchronise from the next `Active`".
    Dropped { count: u64 },
    /// A non-heartbeat control frame. `Debug` prints only its `type`.
    Message(Value),
    /// The session ended; a reconnect follows unless the host was cancelled.
    Disconnected(CloseReason),
    /// A failure that retrying cannot fix (`kind` is a stable label, see
    /// [`RelayError::permanent_kind`], or `invalid-origin` for a director origin that is rejected
    /// for any other reason). After `max_permanent_failures` identical occurrences in a row (or the
    /// time window for clock-dependent kinds) `run_host` returns `Err`.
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
            Self::Dropped { count } => f.debug_struct("Dropped").field("count", count).finish(),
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

/// Replaces the event at `i` by a loss marker, merged into an adjacent marker when there is one.
fn mark_dropped(q: &mut VecDeque<HostEvent>, i: usize) {
    if i > 0 && matches!(q[i - 1], HostEvent::Dropped { .. }) {
        q.remove(i);
        if let Some(HostEvent::Dropped { count }) = q.get_mut(i - 1) {
            *count += 1;
        }
    } else if matches!(q.get(i + 1), Some(HostEvent::Dropped { .. })) {
        q.remove(i);
        if let Some(HostEvent::Dropped { count }) = q.get_mut(i) {
            *count += 1;
        }
    } else {
        q[i] = HostEvent::Dropped { count: 1 };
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

    /// Never blocks, and the queue stays bounded: at most `capacity` real events plus the
    /// [`HostEvent::Dropped`] markers between them. At capacity the oldest `Message` is dropped,
    /// else the oldest `Active`/`Disconnected` (or the new `Message` when only those are queued);
    /// every drop is counted in a marker at the place of the loss. A repeated `PermanentFailure`
    /// of the same kind replaces the queued one.
    fn push(&self, ev: HostEvent) {
        {
            let mut g = self.queue.lock().expect("outbox lock");
            if g.1 {
                return;
            }
            let q = &mut g.0;
            if let (
                HostEvent::PermanentFailure { kind, .. },
                Some(HostEvent::PermanentFailure { kind: last, .. }),
            ) = (&ev, q.back())
                && kind == last
            {
                *q.back_mut().expect("checked") = ev;
                drop(g);
                self.notify.notify_one();
                return;
            }
            let is_message = matches!(ev, HostEvent::Message(_));
            while q
                .iter()
                .filter(|e| !matches!(e, HostEvent::Dropped { .. }))
                .count()
                >= self.capacity
            {
                let victim = q
                    .iter()
                    .position(|e| matches!(e, HostEvent::Message(_)))
                    .or_else(|| {
                        q.iter().position(|e| {
                            matches!(e, HostEvent::Active { .. } | HostEvent::Disconnected(_))
                        })
                    });
                match victim {
                    Some(i) => {
                        tracing::warn!("event queue full; dropping the oldest event");
                        mark_dropped(q, i);
                    }
                    None if is_message => {
                        tracing::warn!("event queue full; dropping a control message");
                        match q.back_mut() {
                            Some(HostEvent::Dropped { count }) => *count += 1,
                            _ => q.push_back(HostEvent::Dropped { count: 1 }),
                        }
                        drop(g);
                        self.notify.notify_one();
                        return;
                    }
                    None => break,
                }
            }
            q.push_back(ev);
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

/// Failures that can come from a transiently wrong clock or a not-yet-ready issuer: they end
/// `run_host` only after persisting for `time_based_failure_window`, not after a count.
fn is_time_based(kind: &str) -> bool {
    matches!(kind, "clock-skew" | "malformed-token")
}

/// The current streak of one permanent failure kind.
struct PermanentRun {
    kind: &'static str,
    count: u32,
    since: Instant,
}

/// Records one permanent failure at `now`; returns the streak length and whether to give up.
fn record_permanent(
    run: &mut Option<PermanentRun>,
    kind: &'static str,
    now: Instant,
    cfg: &HostConfig,
) -> (u32, bool) {
    let r = match run {
        Some(r) if r.kind == kind => {
            r.count = r.count.saturating_add(1);
            r
        }
        _ => run.insert(PermanentRun {
            kind,
            count: 1,
            since: now,
        }),
    };
    let give_up = if is_time_based(kind) {
        now.saturating_duration_since(r.since) >= cfg.time_based_failure_window
    } else {
        r.count >= cfg.max_permanent_failures
    };
    (r.count, give_up)
}

async fn supervise<P: TokenProvider>(
    cfg: &HostConfig,
    host: &Arc<HostIdentity>,
    provider: &Arc<P>,
    outbox: &Outbox,
    cancel: &CancellationToken,
) -> Result<(), RelayError> {
    if let Err(e) = check_origin(&cfg.director_origin, &cfg.control.transport) {
        // Any rejected director origin is final, whether insecure or malformed.
        outbox.push(HostEvent::PermanentFailure {
            kind: e.permanent_kind().unwrap_or("invalid-origin"),
            error: e.to_string(),
            occurrences: 1,
        });
        return Err(e);
    }
    let http = http_client();
    let mut resume: Option<ResumeState> = None; // memory only, same process lifetime
    let mut ever_connected = false;
    let mut failures: u32 = 0; // consecutive failed connects (backoff exponent)
    let mut flaps: u32 = 0; // consecutive sessions that ended soon after becoming active
    let mut permanent: Option<PermanentRun> = None;
    let mut rebind_failures: u32 = 0; // consecutive rebind attempts that failed without a refusal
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
            if resume.is_some() && rebind_failures >= cfg.max_rebind_attempts {
                tracing::info!(
                    rebind_failures,
                    "rebind kept failing without a refusal; dropping the resume state"
                );
                resume = None;
            }
            let had_resume = resume.is_some();
            let r = connect(
                host,
                &a,
                Arc::clone(provider),
                &mut resume,
                &cfg.control,
                cancel,
            )
            .await;
            // A failure that left the resume state in place was a failed rebind attempt (token
            // trouble and cancellation say nothing about the relay).
            rebind_failures = match &r {
                Err(e)
                    if had_resume
                        && resume.is_some()
                        && !matches!(
                            e,
                            RelayError::Token(_)
                                | RelayError::MalformedToken(_)
                                | RelayError::Cancelled
                        ) =>
                {
                    rebind_failures.saturating_add(1)
                }
                Err(_) if resume.is_some() => rebind_failures,
                _ => 0,
            };
            r
        };
        let mut session = match attempt.await {
            Ok(v) => v,
            Err(RelayError::Cancelled) => return Ok(()),
            Err(e) => {
                if let Some(kind) = e.permanent_kind() {
                    let (occurrences, give_up) =
                        record_permanent(&mut permanent, kind, Instant::now(), cfg);
                    outbox.push(HostEvent::PermanentFailure {
                        kind,
                        error: e.to_string(),
                        occurrences,
                    });
                    if give_up {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(window_secs: u64) -> HostConfig {
        HostConfig {
            time_based_failure_window: Duration::from_secs(window_secs),
            max_permanent_failures: 5,
            ..HostConfig::new("https://relay.example.test")
        }
    }

    /// A fake clock: instants are the test's start plus an offset in seconds.
    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn clock_dependent_failures_give_up_only_after_the_window_not_after_a_count() {
        let (c, t0) = (cfg(300), Instant::now());
        for kind in ["clock-skew", "malformed-token"] {
            let mut run = None;
            // Twenty attempts in the first minute never end the run.
            for i in 0..20 {
                let (n, give_up) = record_permanent(&mut run, kind, at(t0, i * 3), &c);
                assert_eq!(n, i as u32 + 1);
                assert!(!give_up, "{kind} attempt {i}");
            }
            assert!(!record_permanent(&mut run, kind, at(t0, 299), &c).1);
            assert!(
                record_permanent(&mut run, kind, at(t0, 300), &c).1,
                "{kind}"
            );
        }
    }

    #[test]
    fn a_healed_or_different_failure_restarts_the_window() {
        let (c, t0) = (cfg(300), Instant::now());
        let mut run = None;
        record_permanent(&mut run, "clock-skew", t0, &c);
        record_permanent(&mut run, "clock-skew", at(t0, 200), &c);
        // another kind interrupts the streak: the window restarts
        let (n, give_up) = record_permanent(&mut run, "malformed-token", at(t0, 250), &c);
        assert_eq!((n, give_up), (1, false));
        assert!(!record_permanent(&mut run, "malformed-token", at(t0, 540), &c).1);
        // success (the caller clears the run) restarts it as well
        run = None;
        assert!(!record_permanent(&mut run, "malformed-token", at(t0, 900), &c).1);
    }

    #[test]
    fn other_permanent_failures_still_count_attempts() {
        let (c, t0) = (cfg(300), Instant::now());
        let mut run = None;
        for i in 1..=4 {
            assert_eq!(
                record_permanent(&mut run, "origin-mismatch", t0, &c),
                (i, false)
            );
        }
        assert_eq!(
            record_permanent(&mut run, "origin-mismatch", t0, &c),
            (5, true)
        );
    }
}
