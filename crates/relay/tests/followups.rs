//! Review follow-ups (host-foundation L8): bounded rebind retries, explicit overflow markers and a
//! bounded outbox, time-based permanent failures, the refresh-floor warning, origin rejection
//! reporting and token fetches that never block heartbeats. Runs against the fake relay.
mod common;

use std::{
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use common::{Cmd, Fake, TestProvider, wait_until};
use gentle_remote_relay::{
    Assignment, BackoffConfig, ControlConfig, ControlEvent, ControlSession, HostConfig, HostEvent,
    HostIdentity, RelayError, TokenError, TokenProvider, TransportPolicy, connect, run_host,
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn fast_backoff() -> BackoffConfig {
    BackoffConfig {
        base: Duration::from_millis(10),
        cap: Duration::from_millis(40),
        max_attempts: 5,
    }
}

fn loopback() -> TransportPolicy {
    TransportPolicy {
        allow_insecure_loopback: true,
        ..TransportPolicy::default()
    }
}

fn host_cfg(f: &Fake) -> HostConfig {
    HostConfig {
        control: ControlConfig {
            transport: loopback(),
            ..ControlConfig::default()
        },
        backoff: fast_backoff(),
        ..HostConfig::new(f.director.clone())
    }
}

fn host() -> Arc<HostIdentity> {
    Arc::new(HostIdentity::from_secret([3u8; 32]))
}

// ---- (1) a rebind that keeps failing without a refusal is abandoned ----

#[tokio::test]
async fn a_rebind_that_keeps_failing_without_a_refusal_falls_back_to_a_plain_hello() {
    let f = Fake::start().await;
    let mut cfg = host_cfg(&f);
    cfg.control.handshake_timeout = Duration::from_millis(300);
    cfg.max_rebind_attempts = 2;
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        cfg,
        host(),
        TestProvider::new(300),
        tx,
        cancel.clone(),
    ));
    assert!(matches!(
        rx.recv().await.unwrap(),
        HostEvent::Active { rebound: false, .. }
    ));
    f.state.cfg.lock().unwrap().stall_rebind = true;
    f.command(Cmd::Drop);
    assert!(matches!(
        rx.recv().await.unwrap(),
        HostEvent::Disconnected(_)
    ));
    let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("the host recovers")
        .unwrap();
    assert!(
        matches!(ev, HostEvent::Active { rebound: false, .. }),
        "{ev:?}"
    );
    let conns = f.conns();
    let resumed: Vec<bool> = conns
        .iter()
        .map(|c| c.hello.get("controlResumeSecret").is_some())
        .collect();
    assert_eq!(
        resumed,
        [false, true, true, false],
        "two rebind attempts, then a plain hello"
    );
    cancel.cancel();
    task.await.unwrap().unwrap();
}

// ---- (2) explicit overflow marker, bounded critical events ----

#[tokio::test]
async fn dropped_messages_are_announced_with_a_count() {
    let f = Fake::start().await;
    let cfg = HostConfig {
        event_queue_capacity: 3,
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(1);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        cfg,
        host(),
        TestProvider::new(300),
        tx,
        cancel.clone(),
    ));
    wait_until("active", || f.conns().first().is_some_and(|c| c.active)).await;
    for n in 0..10 {
        f.command(Cmd::Text(json!({ "type": "note", "n": n }).to_string()));
    }
    f.command(Cmd::Ping(1));
    wait_until("pong", || {
        f.conns()[0]
            .frames
            .contains(&json!({ "type": "pong", "t": 1 }))
    })
    .await;
    let (mut messages, mut dropped) = (0u64, 0u64);
    let mut last = None;
    while last != Some(9) {
        match tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("newest message arrives")
            .unwrap()
        {
            HostEvent::Message(v) => {
                messages += 1;
                last = v["n"].as_u64();
            }
            HostEvent::Dropped {
                messages: m,
                state_events,
            } => {
                assert_eq!(state_events, 0, "only messages were lost");
                dropped += m;
            }
            _ => {}
        }
    }
    assert!(dropped > 0, "an overflow marker was emitted");
    assert_eq!(messages + dropped, 10, "every note is delivered or counted");
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn critical_events_are_bounded_too_and_overflow_is_announced() {
    let f = Fake::start().await;
    {
        // Exactly 14 sessions flap (Active/Disconnected); the 15th stays up, so nothing is
        // produced while the receiver drains and the bound below is exact.
        let mut c = f.state.cfg.lock().unwrap();
        c.drop_after_active = true;
        c.drop_limit = 14;
    }
    let cfg = HostConfig {
        event_queue_capacity: 4,
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(1);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        cfg,
        host(),
        TestProvider::new(300),
        tx,
        cancel.clone(),
    ));
    // Nobody reads while the session flaps far more often than the queue can hold.
    wait_until("the stable session", || {
        f.conns().get(14).is_some_and(|c| c.active)
    })
    .await;
    // A pong proves the 15th session's loop is running, i.e. its `Active` is already queued:
    // production has stopped, so nothing changes while the receiver drains below.
    f.command(Cmd::Ping(1));
    wait_until("pong", || {
        f.conns()[14]
            .frames
            .contains(&json!({ "type": "pong", "t": 1 }))
    })
    .await;
    // The bound is checked before cancelling; the drain ends when the receiver has been idle
    // for a while (waiting longer can only ever add events, never hide an excess).
    let mut all = Vec::new();
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
        all.push(ev);
    }
    cancel.cancel();
    task.await.unwrap().unwrap();
    // queue capacity + one merged loss marker + one in the channel + one in the forwarder's hand
    assert!(
        all.len() <= 4 + 1 + 2,
        "bounded, got {}: {all:?}",
        all.len()
    );
    assert!(
        all.iter().any(|e| matches!(
            e,
            HostEvent::Dropped { state_events, .. } if *state_events > 0
        )),
        "{all:?}"
    );
}

#[tokio::test]
async fn a_refused_connection_is_a_dial_error_that_never_reached_the_relay() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let cfg = ControlConfig {
        transport: loopback(),
        ..ControlConfig::default()
    };
    let a = Assignment::new(format!("http://127.0.0.1:{port}"), 7, "lease-secret-1");
    let r = connect(
        &HostIdentity::from_secret([3u8; 32]),
        &a,
        TestProvider::new(300),
        &mut None,
        &cfg,
        &CancellationToken::new(),
    )
    .await;
    let e = r.expect_err("nothing listens");
    assert!(matches!(e, RelayError::Dial(_)), "{e:?}");
    assert!(!e.reached_relay());
}

#[tokio::test]
async fn a_stall_before_the_upgrade_is_a_dial_error_and_after_it_a_handshake_timeout() {
    // A short handshake timeout only where a stall is expected; a generous one for the plain
    // hello, so a slow machine cannot fail the successful leg. Every connect is also bounded by
    // an outer timeout: a regression fails with a message instead of hanging.
    let stall_cfg = ControlConfig {
        transport: loopback(),
        handshake_timeout: Duration::from_millis(300),
        ..ControlConfig::default()
    };
    let ok_cfg = ControlConfig {
        transport: loopback(),
        handshake_timeout: Duration::from_secs(10),
        ..ControlConfig::default()
    };
    let outer = Duration::from_secs(30);
    // Accepts the TCP connection and never answers the WebSocket upgrade.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = Assignment::new(
        format!("http://{}", l.local_addr().unwrap()),
        7,
        "lease-secret-1",
    );
    let held = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            open.push(s);
        }
    });
    let e = tokio::time::timeout(
        outer,
        connect(
            &HostIdentity::from_secret([3u8; 32]),
            &a,
            TestProvider::new(300),
            &mut None,
            &stall_cfg,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("the stalled upgrade must fail within the handshake timeout, not hang")
    .expect_err("the upgrade never completes");
    held.abort();
    assert!(matches!(e, RelayError::Dial(_)), "{e:?}");
    assert!(!e.reached_relay(), "no relay answered: {e:?}");

    // Sibling: the upgrade completes, then the relay never answers the (rebind) hello.
    let f = Fake::start().await;
    let a = Assignment::new(f.cell_url.clone(), 7, "lease-secret-1");
    let host = HostIdentity::from_secret([3u8; 32]);
    let mut first = tokio::time::timeout(
        outer,
        connect(
            &host,
            &a,
            TestProvider::new(300),
            &mut None,
            &ok_cfg,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("the plain hello timed out against the fake relay")
    .expect("plain hello");
    let mut resume = first.take_resume_state();
    assert!(resume.is_some());
    f.state.cfg.lock().unwrap().stall_rebind = true;
    let e = tokio::time::timeout(
        outer,
        connect(
            &host,
            &a,
            TestProvider::new(300),
            &mut resume,
            &stall_cfg,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("the stalled hello must fail within the handshake timeout, not hang")
    .expect_err("the hello is never answered");
    assert!(matches!(e, RelayError::HandshakeTimeout), "{e:?}");
    assert!(e.reached_relay());
}

// ---- (3) clock-dependent failures are time based, not count based ----

struct HealingProvider {
    started: Instant,
    heal_after: Duration,
}
impl TokenProvider for HealingProvider {
    async fn token(&self) -> Result<String, TokenError> {
        if self.started.elapsed() < self.heal_after {
            return Ok("not-a-jwt".into());
        }
        TestProvider::new(300).token().await
    }
}

#[tokio::test]
async fn a_malformed_token_that_heals_is_not_given_up_on_after_a_few_attempts() {
    let f = Fake::start().await;
    let cfg = HostConfig {
        max_permanent_failures: 2,
        time_based_failure_window: Duration::from_secs(30),
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        cfg,
        host(),
        Arc::new(HealingProvider {
            started: Instant::now(),
            heal_after: Duration::from_millis(700),
        }),
        tx,
        cancel.clone(),
    ));
    let mut failures = 0u32;
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("events")
            .unwrap()
        {
            HostEvent::PermanentFailure {
                kind, occurrences, ..
            } => {
                assert_eq!(kind, "malformed-token");
                failures = occurrences;
            }
            HostEvent::Active { .. } => break,
            _ => {}
        }
    }
    assert!(failures > 2, "kept retrying past the old count limit");
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_malformed_token_that_persists_past_the_window_ends_run_host() {
    let f = Fake::start().await;
    let cfg = HostConfig {
        time_based_failure_window: Duration::from_millis(400),
        ..host_cfg(&f)
    };
    let (tx, _rx) = mpsc::channel(64);
    let t0 = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        run_host(
            cfg,
            host(),
            Arc::new(HealingProvider {
                started: Instant::now(),
                heal_after: Duration::from_secs(3600),
            }),
            tx,
            CancellationToken::new(),
        ),
    )
    .await
    .expect("gives up");
    assert!(matches!(r, Err(RelayError::MalformedToken(_))), "{r:?}");
    assert!(t0.elapsed() >= Duration::from_millis(400));
}

// ---- (4) refresh floor above the token lifetime warns exactly once ----

#[derive(Default, Clone)]
struct Warnings(Arc<Mutex<Vec<String>>>);

struct Msg(String);
impl tracing::field::Visit for Msg {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        if f.name() == "message" {
            self.0 = format!("{v:?}");
        }
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        if *e.metadata().level() == tracing::Level::WARN {
            let mut m = Msg(String::new());
            e.record(&mut m);
            self.0.lock().unwrap().push(m.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn a_refresh_floor_longer_than_the_token_lifetime_warns_once() {
    let w = Warnings::default();
    let _guard = tracing::subscriber::set_default(w.clone());
    let f = Fake::start().await;
    let provider = TestProvider::new(1);
    let cfg = ControlConfig {
        refresh_min_interval: Duration::from_millis(1500),
        transport: loopback(),
        ..ControlConfig::default()
    };
    let a = Assignment::new(f.cell_url.clone(), 7, "lease-secret-1");
    let s = connect(
        &HostIdentity::from_secret([3u8; 32]),
        &a,
        Arc::clone(&provider),
        &mut None,
        &cfg,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let (_rx, _h) = drive(s);
    wait_until("two refreshes", || {
        f.conns()[0]
            .frames
            .iter()
            .filter(|v| v["type"] == "auth-refresh")
            .count()
            >= 2
    })
    .await;
    let floor: Vec<_> =
        w.0.lock()
            .unwrap()
            .iter()
            .filter(|m| m.contains("refresh floor"))
            .cloned()
            .collect();
    assert_eq!(floor.len(), 1, "{floor:?}");
    assert!(!floor[0].contains("eyJ"), "no token in the log line");
}

fn drive(
    mut s: ControlSession<TestProvider>,
) -> (
    mpsc::UnboundedReceiver<ControlEvent>,
    tokio::task::JoinHandle<ControlSession<TestProvider>>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let h = tokio::spawn(async move {
        loop {
            let ev = s.next_event().await;
            let closed = matches!(ev, ControlEvent::Closed(_));
            let _ = tx.send(ev);
            if closed {
                return s;
            }
        }
    });
    (rx, h)
}

// ---- (5) every rejected director origin is reported ----

#[tokio::test]
async fn a_director_origin_rejected_for_any_reason_is_reported_as_a_permanent_failure() {
    for bad in ["ftp://relay.example.test", "https://", "https://a b"] {
        let (tx, mut rx) = mpsc::channel(8);
        let r = run_host(
            HostConfig::new(bad),
            host(),
            TestProvider::new(300),
            tx,
            CancellationToken::new(),
        )
        .await;
        assert!(r.is_err(), "{bad}: {r:?}");
        match rx.recv().await {
            Some(HostEvent::PermanentFailure {
                kind: "invalid-origin",
                occurrences: 1,
                ..
            }) => {}
            other => panic!("{bad}: {other:?}"),
        }
    }
}

// ---- (6) a slow token fetch never blocks heartbeats ----

#[tokio::test]
async fn pings_are_answered_while_a_slow_refresh_token_fetch_is_pending() {
    let f = Fake::start().await;
    let provider = TestProvider::new(3);
    let cfg = ControlConfig {
        refresh_lead_min: Duration::from_millis(1500),
        refresh_lead_max: Duration::from_millis(1500),
        refresh_min_interval: Duration::from_millis(100),
        transport: TransportPolicy {
            token_timeout: Duration::from_secs(60),
            ..loopback()
        },
        ..ControlConfig::default()
    };
    let a = Assignment::new(f.cell_url.clone(), 7, "lease-secret-1");
    let s = connect(
        &HostIdentity::from_secret([3u8; 32]),
        &a,
        Arc::clone(&provider),
        &mut None,
        &cfg,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    provider.hang_next.store(1, Ordering::SeqCst);
    let (_rx, _h) = drive(s);
    wait_until("the refresh fetch is hanging", || provider.calls() >= 2).await;
    f.command(Cmd::Ping(42));
    tokio::time::timeout(Duration::from_secs(2), async {
        while !f.conns()[0]
            .frames
            .contains(&json!({ "type": "pong", "t": 42 }))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the pong arrives while the token fetch is still pending");
}
