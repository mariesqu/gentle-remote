//! Reconnect loop: assign → control session → events, with backoff and in-memory rebind.
//!
//! The session task never waits for the consumer: events go into a bounded outbox (see
//! `Outbox::push` for the eviction order; a `Message` never evicts a state event) that a separate
//! task forwards to the receiver, so pings keep being answered while the receiver is slow.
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
    /// Events buffered for a slow receiver (plus one merged [`HostEvent::Dropped`] marker); beyond
    /// this events are dropped and counted there (messages first, state events only as needed).
    pub event_queue_capacity: usize,
    /// Consecutive failed rebind attempts (the resume hello reached the relay and went unanswered or
    /// was cut; dial-level failures do not count) after which the resume state is dropped and a plain hello is sent.
    pub max_rebind_attempts: u32,
    /// A same-kind clock-dependent failure ends `run_host` once it has persisted this long AND
    /// occurred `max_permanent_failures` times in a row.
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
    /// Events were dropped from the full queue (the receiver was too slow): `messages` control
    /// messages and `state_events` (`Active`/`Disconnected`/`PermanentFailure`). One marker
    /// merges all losses since it was queued and sits at the point of the newest loss, so every
    /// event before it in the stream was queued before that loss. Treat it as "resynchronise from
    /// the next `Active`".
    Dropped { messages: u64, state_events: u64 },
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
            Self::Dropped {
                messages,
                state_events,
            } => f
                .debug_struct("Dropped")
                .field("messages", messages)
                .field("state_events", state_events)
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

fn is_marker(e: &HostEvent) -> bool {
    matches!(e, HostEvent::Dropped { .. })
}

fn is_state_event(e: &HostEvent) -> bool {
    matches!(e, HostEvent::Active { .. } | HostEvent::Disconnected(_))
}

/// Counts one lost event in the queue's single loss marker. `at` is the queued victim; `None`
/// means the incoming event itself was dropped (a loss at the back). The marker ends at the later
/// of its current place and the place of this loss, never earlier: losses are announced late,
/// never early, so no event queued before a loss (such as an `Active`) is read after the marker
/// that reports it.
fn record_loss(q: &mut VecDeque<HostEvent>, at: Option<usize>, message: bool) {
    let (mut messages, mut state_events) = (u64::from(message), u64::from(!message));
    let marker_index = q.iter().position(is_marker);
    // `pick_victim` only matches Message, Active, Disconnected and PermanentFailure, never Dropped.
    debug_assert!(marker_index.is_none() || at != marker_index);
    let Some(m) = marker_index else {
        let marker = HostEvent::Dropped {
            messages,
            state_events,
        };
        match at {
            Some(i) => q[i] = marker,
            None => q.push_back(marker),
        }
        return;
    };
    if let Some(i) = at
        && i < m
    {
        // The loss is ahead of the marker: drop the victim and count it where the marker is.
        q.remove(i);
        if let Some(HostEvent::Dropped {
            messages: mm,
            state_events: ms,
        }) = q.get_mut(m - 1)
        {
            *mm += messages;
            *ms += state_events;
        }
        return;
    }
    // The loss is behind the marker (a later victim, or the incoming event): move the marker
    // back to it.
    if let Some(HostEvent::Dropped {
        messages: mm,
        state_events: ms,
    }) = q.remove(m)
    {
        messages += mm;
        state_events += ms;
    }
    let marker = HostEvent::Dropped {
        messages,
        state_events,
    };
    match at {
        Some(i) => q[i - 1] = marker,
        None => q.push_back(marker),
    }
}

/// The queued event that makes room for `incoming`, if any (see [`Outbox::push`]).
fn pick_victim(q: &VecDeque<HostEvent>, incoming: &HostEvent) -> Option<usize> {
    let oldest_message = q.iter().position(|e| matches!(e, HostEvent::Message(_)));
    match incoming {
        HostEvent::Message(_) => oldest_message,
        HostEvent::Active { .. } => oldest_message.or_else(|| q.iter().position(is_state_event)),
        HostEvent::Disconnected(_) => {
            // The latest Active is the live session: never evicted by a later event.
            let latest_active = q
                .iter()
                .rposition(|e| matches!(e, HostEvent::Active { .. }));
            oldest_message.or_else(|| {
                q.iter()
                    .enumerate()
                    .position(|(i, e)| is_state_event(e) && Some(i) != latest_active)
            })
        }
        // A permanent failure means there is no live session: any state event may go, and the
        // oldest failure of another kind as the last resort.
        HostEvent::PermanentFailure { .. } => oldest_message
            .or_else(|| q.iter().position(is_state_event))
            .or_else(|| {
                q.iter()
                    .position(|e| matches!(e, HostEvent::PermanentFailure { .. }))
            }),
        HostEvent::Dropped { .. } => None,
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

    /// Never blocks, and the queue stays bounded: at most `capacity` real events plus one merged
    /// [`HostEvent::Dropped`] marker. A new `PermanentFailure` replaces a queued one of the same
    /// kind. At capacity:
    /// * a new `Message` evicts the oldest queued `Message`; with none queued it is itself
    ///   dropped (it never evicts a state event or a failure);
    /// * `Active`/`Disconnected` evict the oldest `Message`, else the oldest `Active`/`Disconnected`
    ///   (never the latest `Active` for a `Disconnected`); with nothing evictable they are
    ///   dropped;
    /// * a new failure kind evicts the oldest `Message`, `Active`/`Disconnected`, else the oldest
    ///   failure.
    ///
    /// Every loss is counted in the marker, messages and state events separately.
    fn push(&self, ev: HostEvent) {
        {
            let mut g = self.queue.lock().expect("outbox lock");
            if g.1 {
                return;
            }
            let q = &mut g.0;
            if let HostEvent::PermanentFailure { kind, .. } = &ev
                && let Some(i) = q.iter().position(
                    |e| matches!(e, HostEvent::PermanentFailure { kind: k, .. } if k == kind),
                )
            {
                q.remove(i);
            }
            while q.iter().filter(|e| !is_marker(e)).count() >= self.capacity {
                match pick_victim(q, &ev) {
                    Some(i) => {
                        tracing::warn!("event queue full; dropping the oldest event");
                        let message = matches!(q[i], HostEvent::Message(_));
                        record_loss(q, Some(i), message);
                    }
                    None => {
                        tracing::warn!("event queue full; dropping the new event");
                        record_loss(q, None, matches!(ev, HostEvent::Message(_)));
                        drop(g);
                        self.notify.notify_one();
                        return;
                    }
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
        // The window must have elapsed AND the streak must be as long as for any other kind:
        // sparse failures with healthy periods between them are not permanent.
        now.saturating_duration_since(r.since) >= cfg.time_based_failure_window
            && r.count >= cfg.max_permanent_failures
    } else {
        r.count >= cfg.max_permanent_failures
    };
    (r.count, give_up)
}

/// The consecutive-failed-rebind counter after one connect attempt. Only a resume hello that
/// reached the relay and was neither refused nor answered counts (a stall, a drop mid-handshake):
/// dial-level failures, token trouble and cancellation leave the counter alone, and anything
/// that consumed the resume state (success, refusal) resets it.
fn next_rebind_failures(
    current: u32,
    had_resume: bool,
    resume_kept: bool,
    outcome: Result<(), &RelayError>,
) -> u32 {
    match outcome {
        Err(e) if had_resume && resume_kept && e.reached_relay() => current.saturating_add(1),
        Err(_) if resume_kept => current,
        _ => 0,
    }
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
            rebind_failures = next_rebind_failures(
                rebind_failures,
                had_resume,
                resume.is_some(),
                r.as_ref().map(|_| ()),
            );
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

    #[test]
    fn sparse_clock_failures_are_not_permanent() {
        let (c, t0) = (cfg(300), Instant::now());
        let mut run = None;
        // one at the start and one after the window: two occurrences are not a streak of five
        assert_eq!(record_permanent(&mut run, "clock-skew", t0, &c), (1, false));
        assert_eq!(
            record_permanent(&mut run, "clock-skew", at(t0, 400), &c),
            (2, false)
        );
        // the count is reached only with the window also elapsed
        for i in 3..=4 {
            assert!(!record_permanent(&mut run, "clock-skew", at(t0, 400 + i), &c).1);
        }
        assert!(record_permanent(&mut run, "clock-skew", at(t0, 405), &c).1);
    }

    #[test]
    fn a_full_count_inside_the_window_is_not_permanent_yet() {
        let (c, t0) = (cfg(300), Instant::now());
        let mut run = None;
        for i in 0..10 {
            assert!(!record_permanent(&mut run, "malformed-token", at(t0, i), &c).1);
        }
        assert!(record_permanent(&mut run, "malformed-token", at(t0, 300), &c).1);
    }

    #[test]
    fn pick_victim_never_returns_the_marker() {
        let active = || HostEvent::Active {
            generation: 1,
            rebound: false,
            active_conn_ids: vec![],
            pending_conns: vec![],
        };
        let marker = || HostEvent::Dropped {
            messages: 1,
            state_events: 0,
        };
        let failure = || HostEvent::PermanentFailure {
            kind: "clock-skew",
            error: String::new(),
            occurrences: 1,
        };
        let incoming = [
            HostEvent::Message(Value::Null),
            active(),
            HostEvent::Disconnected(crate::CloseReason::SilenceTimeout),
            failure(),
            marker(),
        ];
        // queues with the marker at the front, in the middle and at the back, over every kind
        let others = [
            HostEvent::Message(Value::Null),
            active(),
            HostEvent::Disconnected(crate::CloseReason::SilenceTimeout),
            failure(),
        ];
        let mut queues = vec![VecDeque::from([marker()])];
        for o in &others {
            let o = || match o {
                HostEvent::Message(v) => HostEvent::Message(v.clone()),
                HostEvent::Active { .. } => active(),
                HostEvent::Disconnected(_) => {
                    HostEvent::Disconnected(crate::CloseReason::SilenceTimeout)
                }
                _ => failure(),
            };
            queues.push(VecDeque::from([marker(), o()]));
            queues.push(VecDeque::from([o(), marker()]));
            queues.push(VecDeque::from([o(), marker(), o()]));
        }
        let mut some_victim = 0;
        for q in &queues {
            let m = q.iter().position(is_marker);
            for ev in &incoming {
                let v = pick_victim(q, ev);
                assert!(v.is_none() || v != m, "{ev:?} picked the marker in {q:?}");
                some_victim += usize::from(v.is_some());
            }
        }
        // the sweep is not vacuous: many (queue, incoming) pairs do pick a victim
        assert!(some_victim > 0, "no pair picked a victim");

        // pinned victims for representative queues (the marker sits at index 0)
        let msg = || HostEvent::Message(Value::Null);
        let disc = || HostEvent::Disconnected(crate::CloseReason::SilenceTimeout);
        let pick = |q: Vec<HostEvent>, ev: HostEvent| pick_victim(&VecDeque::from(q), &ev);
        // a message incoming evicts the oldest queued message
        assert_eq!(pick(vec![marker(), msg(), active()], msg()), Some(1));
        // without messages, Active evicts the oldest state event
        assert_eq!(pick(vec![marker(), active(), disc()], active()), Some(1));
        // Disconnected never evicts the latest Active: it takes the older state event
        assert_eq!(pick(vec![marker(), disc(), active()], disc()), Some(1));
        assert_eq!(pick(vec![marker(), active()], disc()), None);
        // a marker incoming never evicts anything
        assert_eq!(pick(vec![marker(), msg(), active()], marker()), None);
    }

    #[test]
    fn rebind_counter_transitions() {
        let stall = RelayError::HandshakeTimeout;
        let dropped = RelayError::Transport("reset".into());
        // a stalled or dropped resume hello counts
        assert_eq!(next_rebind_failures(0, true, true, Err(&stall)), 1);
        assert_eq!(next_rebind_failures(1, true, true, Err(&dropped)), 2);
        // dial-level failures, token trouble and cancellation leave it alone
        for e in [
            RelayError::Dial("connection refused".into()),
            RelayError::Token(crate::TokenError("down".into())),
            RelayError::MalformedToken("x".into()),
            RelayError::Cancelled,
        ] {
            assert_eq!(next_rebind_failures(1, true, true, Err(&e)), 1, "{e:?}");
        }
        // success, or a failure that consumed the resume state (refusal, then a failed hello)
        assert_eq!(next_rebind_failures(1, true, false, Ok(())), 0);
        assert_eq!(next_rebind_failures(1, true, false, Err(&stall)), 0);
        // no resume state was in play
        assert_eq!(next_rebind_failures(0, false, false, Err(&stall)), 0);
    }

    #[test]
    fn only_failures_after_the_hello_count_as_reaching_the_relay() {
        assert!(RelayError::HandshakeTimeout.reached_relay());
        assert!(RelayError::Transport("x".into()).reached_relay());
        assert!(RelayError::Protocol("x").reached_relay());
        assert!(!RelayError::Dial("x".into()).reached_relay());
        // Control leg: the hello was never sent. Data leg: it was, on an established session.
        assert!(!RelayError::TrustStore("x".into()).reached_relay());
        assert!(!RelayError::CertificateRejected("x".into()).reached_relay());
        assert!(RelayError::DataTrustStore("x".into()).reached_relay());
        assert!(RelayError::DataCertificateRejected("x".into()).reached_relay());
        assert!(!RelayError::AssignStatus(500).reached_relay());
    }

    // ---- outbox bound ----

    fn msg(n: u64) -> HostEvent {
        HostEvent::Message(serde_json::json!({ "type": "note", "n": n }))
    }
    fn active(g: u64) -> HostEvent {
        HostEvent::Active {
            generation: g,
            rebound: false,
            active_conn_ids: vec![],
            pending_conns: vec![],
        }
    }
    fn disc() -> HostEvent {
        HostEvent::Disconnected(CloseReason::SilenceTimeout)
    }
    fn perm(kind: &'static str) -> HostEvent {
        HostEvent::PermanentFailure {
            kind,
            error: String::new(),
            occurrences: 1,
        }
    }
    fn snapshot(o: &Outbox) -> Vec<String> {
        o.queue
            .lock()
            .unwrap()
            .0
            .iter()
            .map(|e| match e {
                HostEvent::Active { generation, .. } => format!("A{generation}"),
                HostEvent::Disconnected(_) => "D".into(),
                HostEvent::Message(v) => format!("M{}", v["n"]),
                HostEvent::PermanentFailure { kind, .. } => format!("P:{kind}"),
                HostEvent::Dropped { .. } => {
                    let (m, s) = loss(e);
                    format!("X{m}/{s}")
                }
            })
            .collect()
    }
    /// (messages, state events) lost, as announced by a marker.
    fn loss(e: &HostEvent) -> (u64, u64) {
        match e {
            HostEvent::Dropped {
                messages,
                state_events,
            } => (*messages, *state_events),
            _ => panic!("not a marker"),
        }
    }
    fn assert_bounded(o: &Outbox) {
        let g = o.queue.lock().unwrap();
        let markers =
            g.0.iter()
                .filter(|e| matches!(e, HostEvent::Dropped { .. }))
                .count();
        assert!(markers <= 1, "one merged marker at most");
        assert!(
            g.0.len() - markers <= o.capacity,
            "real events within capacity"
        );
    }

    #[test]
    fn a_message_never_evicts_state_events_and_is_itself_counted() {
        let o = Outbox::new(3);
        o.push(active(1));
        o.push(disc());
        o.push(perm("clock-skew"));
        o.push(msg(1));
        o.push(msg(2));
        assert_eq!(snapshot(&o), ["A1", "D", "P:clock-skew", "X2/0"]);
        assert_bounded(&o);
    }

    #[test]
    fn a_queue_full_of_state_events_drops_the_new_message_and_nothing_else() {
        let o = Outbox::new(2);
        o.push(active(1));
        o.push(disc());
        o.push(msg(1));
        assert_eq!(snapshot(&o), ["A1", "D", "X1/0"]);
        assert_bounded(&o);
    }

    #[test]
    fn a_message_evicts_the_oldest_message_when_one_is_queued() {
        let o = Outbox::new(2);
        o.push(active(1));
        o.push(msg(1));
        o.push(msg(2));
        assert_eq!(snapshot(&o), ["A1", "X1/0", "M2"]);
        assert_bounded(&o);
    }

    #[test]
    fn state_events_evict_the_oldest_message_first_then_the_oldest_state_event() {
        let o = Outbox::new(3);
        o.push(active(1));
        o.push(msg(1));
        o.push(disc());
        o.push(active(2)); // full: the message goes
        assert_eq!(snapshot(&o), ["A1", "X1/0", "D", "A2"]);
        o.push(disc()); // no message left: the oldest state event (A1) goes
        assert_eq!(snapshot(&o), ["X1/1", "D", "A2", "D"]);
        assert_bounded(&o);
    }

    #[test]
    fn a_loss_after_an_active_is_announced_after_that_active() {
        let o = Outbox::new(2);
        o.push(msg(1));
        o.push(msg(2));
        o.push(msg(3)); // M1 goes: the marker exists before the session restarts
        o.push(disc());
        o.push(active(2));
        assert_eq!(snapshot(&o), ["X3/0", "D", "A2"]);
        o.push(msg(4)); // only state events queued: M4 itself is lost, after A2
        assert_eq!(snapshot(&o), ["D", "A2", "X4/0"]);
        assert_bounded(&o);
        // At capacity 1 a Disconnected that cannot evict the live Active is reported after it.
        let o = Outbox::new(1);
        o.push(active(1));
        o.push(active(2));
        o.push(disc());
        assert_eq!(snapshot(&o), ["A2", "X0/2"]);
        assert_bounded(&o);
        // A victim ahead of the marker never pulls the marker in front of an Active it follows.
        let o = Outbox::new(2);
        o.push(active(1));
        o.push(active(2));
        o.push(msg(4)); // only state events queued: M4 is lost after A2
        assert_eq!(snapshot(&o), ["A1", "A2", "X1/0"]);
        o.push(active(3)); // evicts A1, ahead of the marker
        assert_eq!(snapshot(&o), ["A2", "X1/1", "A3"]);
        assert_bounded(&o);
    }

    #[test]
    fn the_latest_active_is_never_evicted_by_a_disconnect() {
        let o = Outbox::new(1);
        o.push(active(1));
        o.push(disc());
        assert_eq!(snapshot(&o), ["A1", "X0/1"]);
        assert_bounded(&o);
        let o = Outbox::new(2);
        o.push(active(1));
        o.push(disc());
        o.push(active(2));
        o.push(disc());
        o.push(disc());
        let s = snapshot(&o);
        assert!(s.contains(&"A2".to_string()), "{s:?}");
        assert_bounded(&o);
    }

    #[test]
    fn a_newer_active_supersedes_the_older_one() {
        let o = Outbox::new(1);
        o.push(active(1));
        o.push(active(2));
        assert_eq!(snapshot(&o), ["X0/1", "A2"]);
    }

    #[test]
    fn alternating_failure_kinds_stay_bounded_at_capacity_one() {
        let o = Outbox::new(1);
        let kinds = [
            "clock-skew",
            "malformed-token",
            "origin-mismatch",
            "assign-unauthorized",
        ];
        for i in 0..40 {
            o.push(perm(kinds[i % kinds.len()]));
            assert_bounded(&o);
        }
        let s = snapshot(&o);
        assert_eq!(s.len(), 2, "{s:?}");
        assert_eq!(s[1], format!("P:{}", kinds[39 % kinds.len()]));
        assert_eq!(s[0], "X0/39");
    }

    #[test]
    fn a_repeated_failure_kind_replaces_the_queued_one_anywhere_in_the_queue() {
        let o = Outbox::new(4);
        o.push(perm("clock-skew"));
        o.push(perm("malformed-token"));
        o.push(perm("clock-skew"));
        o.push(perm("clock-skew"));
        assert_eq!(snapshot(&o), ["P:malformed-token", "P:clock-skew"]);
    }

    #[test]
    fn the_outbox_stays_bounded_under_every_mix_of_events() {
        for cap in 1..=4 {
            let o = Outbox::new(cap);
            for i in 0..200u64 {
                match i % 7 {
                    3 => o.push(active(i)),
                    4 => o.push(disc()),
                    5 => o.push(perm(["a", "b", "c"][(i / 7 % 3) as usize])),
                    _ => o.push(msg(i)),
                }
                assert_bounded(&o);
            }
        }
    }
}
