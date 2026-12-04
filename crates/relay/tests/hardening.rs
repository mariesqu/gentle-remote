//! Hardening rules from the review follow-ups (host-foundation L6): origin policy, resume binding,
//! Debug redaction, bounded token fetches, refresh pacing, reconnect behaviour and permanent
//! failures. Everything runs against the fake relay in `common`.
mod common;

use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use common::{Cmd, Fake, TestProvider, wait_until};
use gentle_remote_relay::{
    ActiveInfo, Assignment, BackoffConfig, CloseReason, ControlConfig, ControlEvent,
    ControlSession, HostConfig, HostEvent, HostIdentity, ProofError, RelayError, TokenError,
    TokenProvider, TransportPolicy, assign, connect, http_client, run_host,
};
use serde_json::{Value, json};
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

fn ctl() -> ControlConfig {
    ControlConfig {
        transport: loopback(),
        ..ControlConfig::default()
    }
}

fn host_cfg(f: &Fake) -> HostConfig {
    HostConfig {
        control: ctl(),
        backoff: fast_backoff(),
        ..HostConfig::new(f.director.clone())
    }
}

/// Fails the test instead of hanging when the future never finishes.
async fn bounded<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), f)
        .await
        .expect("finished within 10 s")
}

fn host() -> Arc<HostIdentity> {
    Arc::new(HostIdentity::from_secret([3u8; 32]))
}

async fn assign_with(
    f: &Fake,
    policy: &TransportPolicy,
    provider: &TestProvider,
    cancel: &CancellationToken,
) -> Result<Assignment, RelayError> {
    assign(
        &http_client(),
        &f.director,
        provider,
        "hostid",
        false,
        &fast_backoff(),
        policy,
        cancel,
    )
    .await
}

async fn dial(
    assignment: &Assignment,
    provider: &Arc<TestProvider>,
    resume: &mut Option<gentle_remote_relay::ResumeState>,
    cfg: &ControlConfig,
    cancel: &CancellationToken,
) -> Result<ControlSession<TestProvider>, RelayError> {
    connect(
        &HostIdentity::from_secret([3u8; 32]),
        assignment,
        Arc::clone(provider),
        resume,
        cfg,
        cancel,
    )
    .await
}

fn refresh_frames(f: &Fake) -> Vec<Value> {
    f.conns()[0]
        .frames
        .iter()
        .filter(|v| v["type"] == "auth-refresh")
        .cloned()
        .collect()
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

// ---- origin policy: https only, loopback http only by explicit test option ----

#[tokio::test]
async fn assign_refuses_a_plain_http_director_unless_the_loopback_test_option_is_set() {
    let f = Fake::start().await; // the fake director is http://127.0.0.1
    let provider = TestProvider::new(300);
    let err = assign_with(
        &f,
        &TransportPolicy::default(),
        &provider,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, RelayError::InsecureOrigin(o) if *o == f.director),
        "{err:?}"
    );
    assert!(f.assigns().is_empty(), "nothing was sent to the director");
    assert_eq!(provider.calls(), 0, "no token was even fetched");
    assert_eq!(err.permanent_kind(), Some("insecure-origin"));

    // The option is loopback-only: another host over http stays refused.
    let err = assign(
        &http_client(),
        "http://relay.example.test",
        provider.as_ref(),
        "hostid",
        false,
        &fast_backoff(),
        &loopback(),
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RelayError::InsecureOrigin(_)), "{err:?}");
    assert_eq!(provider.calls(), 0);

    assign_with(&f, &loopback(), &provider, &CancellationToken::new())
        .await
        .unwrap();
}

#[tokio::test]
async fn assign_refuses_an_insecure_cell_url_from_the_director() {
    let f = Fake::start().await;
    let provider = TestProvider::new(300);
    f.state.cfg.lock().unwrap().assign_cell_url = Some("http://relay.example.test".into());
    let err = assign_with(&f, &loopback(), &provider, &CancellationToken::new())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, RelayError::InsecureOrigin(o) if o == "http://relay.example.test"),
        "{err:?}"
    );

    // https cell URLs are accepted and kept byte for byte.
    f.state.cfg.lock().unwrap().assign_cell_url = Some("https://relay.example.test".into());
    let a = assign_with(&f, &loopback(), &provider, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(a.cell_url, "https://relay.example.test");
}

#[tokio::test]
async fn connect_refuses_an_insecure_cell_url_before_dialling() {
    let f = Fake::start().await;
    let provider = TestProvider::new(300);
    let cancel = CancellationToken::new();
    let a = Assignment::new(f.cell_url.clone(), 7, "lease-secret-1");
    let err = dial(&a, &provider, &mut None, &ControlConfig::default(), &cancel)
        .await
        .unwrap_err();
    assert!(matches!(err, RelayError::InsecureOrigin(_)), "{err:?}");
    assert_eq!(provider.calls(), 0, "no token minted for an insecure dial");
    assert!(f.conns().is_empty(), "nothing was dialled");

    let far = Assignment::new("http://relay.example.test:9", 7, "lease");
    let err = dial(&far, &provider, &mut None, &ctl(), &cancel)
        .await
        .unwrap_err();
    assert!(matches!(err, RelayError::InsecureOrigin(_)), "{err:?}");
}

#[tokio::test]
async fn run_host_refuses_an_insecure_director_and_reports_it() {
    let f = Fake::start().await;
    let cfg = HostConfig::new(f.director.clone()); // defaults: https only
    let (tx, mut rx) = mpsc::channel(8);
    let r = bounded(run_host(
        cfg,
        host(),
        TestProvider::new(300),
        tx,
        CancellationToken::new(),
    ))
    .await;
    assert!(matches!(r, Err(RelayError::InsecureOrigin(_))), "{r:?}");
    match rx.recv().await.unwrap() {
        HostEvent::PermanentFailure { kind, .. } => assert_eq!(kind, "insecure-origin"),
        other => panic!("{other:?}"),
    }
    assert!(f.assigns().is_empty());
}

// ---- resume state is bound to the cell that issued it ----

#[tokio::test]
async fn resume_state_is_never_sent_to_another_cell() {
    let a = Fake::start().await;
    let b = Fake::start().await;
    let provider = TestProvider::new(300);
    let cancel = CancellationToken::new();
    let mut s = dial(
        &Assignment::new(a.cell_url.clone(), 7, "lease-secret-1"),
        &provider,
        &mut None,
        &ctl(),
        &cancel,
    )
    .await
    .unwrap();
    let mut resume = s.take_resume_state();
    assert!(resume.is_some());
    let secret = a.conns()[0].secret_sent_by_relay.clone();

    let s2 = dial(
        &Assignment::new(b.cell_url.clone(), 7, "lease-secret-1"),
        &provider,
        &mut resume,
        &ctl(),
        &cancel,
    )
    .await
    .unwrap();
    assert!(!s2.rebound(), "a different cell never rebinds");
    let conns = b.conns();
    assert_eq!(
        conns.len(),
        1,
        "one plain hello, no refused rebind attempt first"
    );
    let hello = conns[0].hello.as_object().unwrap();
    assert!(
        !hello.contains_key("controlResumeSecret"),
        "secret not sent to cell B"
    );
    assert!(!hello.contains_key("previousGeneration"));
    assert!(!conns[0].hello.to_string().contains(&secret));
    assert!(resume.is_none(), "the foreign state is dropped");
}

// ---- Debug never prints tickets ----

#[test]
fn debug_output_redacts_pending_conns_and_conn_tickets() {
    let pending = vec![json!({ "connId": "c1", "connTicket": "TICKET-SECRET-1" })];
    let info = ActiveInfo {
        generation: 4,
        lease_expires_at: 99,
        active_conn_ids: vec!["c0".into()],
        pending_conns: pending.clone(),
    };
    let d = format!("{info:?}");
    assert!(
        !d.contains("TICKET-SECRET-1") && !d.contains("connTicket"),
        "{d}"
    );
    assert!(d.contains("generation: 4"), "{d}");

    let ev = HostEvent::Active {
        generation: 4,
        rebound: false,
        active_conn_ids: vec![],
        pending_conns: pending,
    };
    let d = format!("{ev:?}");
    assert!(
        !d.contains("TICKET-SECRET-1") && !d.contains("connTicket"),
        "{d}"
    );

    let frame =
        json!({ "type": "connection-open", "connId": "c1", "connTicket": "TICKET-SECRET-2" });
    let d = format!("{:?}", HostEvent::Message(frame.clone()));
    assert!(
        !d.contains("TICKET-SECRET-2") && !d.contains("connTicket"),
        "{d}"
    );
    assert!(
        d.contains("connection-open"),
        "the frame type stays visible: {d}"
    );
    let d = format!("{:?}", ControlEvent::Message(frame));
    assert!(
        !d.contains("TICKET-SECRET-2") && !d.contains("connTicket"),
        "{d}"
    );
    assert!(d.contains("connection-open"), "{d}");
}

// ---- token fetches are bounded and cancellable ----

#[tokio::test]
async fn a_hung_token_fetch_times_out_and_is_cancellable_in_assign_and_connect() {
    let f = Fake::start().await;
    let provider = TestProvider::new(300);
    let short = TransportPolicy {
        token_timeout: Duration::from_millis(150),
        ..loopback()
    };
    provider.hang_next.store(1, Ordering::SeqCst);
    let t0 = Instant::now();
    let err = bounded(assign_with(
        &f,
        &short,
        &provider,
        &CancellationToken::new(),
    ))
    .await
    .unwrap_err();
    assert!(matches!(err, RelayError::Token(_)), "{err:?}");
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert!(f.assigns().is_empty());

    provider.hang_next.store(1, Ordering::SeqCst);
    let cfg = ControlConfig {
        transport: short,
        ..ctl()
    };
    let a = Assignment::new(f.cell_url.clone(), 7, "lease-secret-1");
    let err = bounded(dial(
        &a,
        &provider,
        &mut None,
        &cfg,
        &CancellationToken::new(),
    ))
    .await
    .unwrap_err();
    assert!(matches!(err, RelayError::Token(_)), "{err:?}");
    assert!(f.conns().is_empty());

    // Cancellation wins over a (long) hung fetch.
    for case in ["assign", "connect"] {
        provider.hang_next.store(1, Ordering::SeqCst);
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            c2.cancel();
        });
        let t0 = Instant::now();
        let err = if case == "assign" {
            bounded(assign_with(&f, &loopback(), &provider, &cancel))
                .await
                .unwrap_err()
        } else {
            bounded(dial(&a, &provider, &mut None, &ctl(), &cancel))
                .await
                .unwrap_err()
        };
        assert!(matches!(err, RelayError::Cancelled), "{case}: {err:?}");
        assert!(t0.elapsed() < Duration::from_secs(3), "{case}");
    }
}

fn refresh_cfg() -> ControlConfig {
    ControlConfig {
        refresh_lead_min: Duration::from_millis(1500),
        refresh_lead_max: Duration::from_millis(1500),
        refresh_retry: Duration::from_millis(100),
        refresh_min_interval: Duration::from_millis(100),
        ..ctl()
    }
}

#[tokio::test]
async fn a_hung_refresh_fetch_times_out_and_is_retried() {
    let f = Fake::start().await;
    let provider = TestProvider::new(3);
    let cfg = ControlConfig {
        transport: TransportPolicy {
            token_timeout: Duration::from_millis(200),
            ..loopback()
        },
        ..refresh_cfg()
    };
    let a = Assignment::new(f.cell_url.clone(), 7, "lease-secret-1");
    let s = dial(&a, &provider, &mut None, &cfg, &CancellationToken::new())
        .await
        .unwrap();
    provider.hang_next.store(1, Ordering::SeqCst);
    let (_rx, _h) = drive(s);
    wait_until("auth-refresh after the hung fetch timed out", || {
        !refresh_frames(&f).is_empty()
    })
    .await;
    assert!(provider.calls() >= 3, "dial, hung fetch, retry");
}

#[tokio::test]
async fn cancellation_interrupts_a_hung_refresh_fetch() {
    let f = Fake::start().await;
    let provider = TestProvider::new(3);
    let cancel = CancellationToken::new();
    let a = Assignment::new(f.cell_url.clone(), 7, "lease-secret-1");
    let cfg = ControlConfig {
        transport: TransportPolicy {
            token_timeout: Duration::from_secs(60),
            ..loopback()
        },
        ..refresh_cfg()
    };
    let s = dial(&a, &provider, &mut None, &cfg, &cancel).await.unwrap();
    provider.hang_next.store(1, Ordering::SeqCst);
    let (mut rx, _h) = drive(s);
    wait_until("the refresh fetch started", || provider.calls() >= 2).await;
    cancel.cancel();
    let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("session reacts to cancellation")
        .unwrap();
    assert!(
        matches!(ev, ControlEvent::Closed(CloseReason::Cancelled)),
        "{ev:?}"
    );
}

// ---- refresh pacing for short-TTL tokens ----

#[tokio::test]
async fn short_ttl_tokens_are_not_refreshed_in_a_tight_loop() {
    let f = Fake::start().await;
    // A 1 s token is always inside the 60-120 s window, so the schedule says "now".
    let provider = TestProvider::new(1);
    let cfg = ControlConfig {
        refresh_min_interval: Duration::from_millis(400),
        ..ctl()
    };
    let a = Assignment::new(f.cell_url.clone(), 7, "lease-secret-1");
    let s = dial(&a, &provider, &mut None, &cfg, &CancellationToken::new())
        .await
        .unwrap();
    let (_rx, _h) = drive(s);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let n = refresh_frames(&f).len();
    assert!(
        (1..=4).contains(&n),
        "refreshes in 1.3 s with a 400 ms floor: {n}"
    );
}

// ---- supervisor behaviour ----

#[tokio::test]
async fn resume_state_survives_a_transient_dial_failure() {
    let f = Fake::start().await;
    let (tx, mut rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        host_cfg(&f),
        host(),
        TestProvider::new(300),
        tx,
        cancel.clone(),
    ));
    assert!(matches!(
        rx.recv().await.unwrap(),
        HostEvent::Active {
            generation: 1,
            rebound: false,
            ..
        }
    ));
    f.state.refuse_next.store(1, Ordering::SeqCst); // the next dial dies before the handshake
    f.command(Cmd::Drop);
    assert!(matches!(
        rx.recv().await.unwrap(),
        HostEvent::Disconnected(_)
    ));
    match rx.recv().await.unwrap() {
        HostEvent::Active {
            generation: 2,
            rebound: true,
            ..
        } => {}
        other => panic!("the rebind must survive the failed dial: {other:?}"),
    }
    assert_eq!(
        f.state.refuse_next.load(Ordering::SeqCst),
        0,
        "the failure happened"
    );
    assert_eq!(f.conns().last().unwrap().hello["previousGeneration"], 1);
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn sessions_that_drop_right_after_active_back_off_exponentially() {
    let f = Fake::start().await;
    f.state.cfg.lock().unwrap().drop_after_active = true;
    let cfg = HostConfig {
        backoff: BackoffConfig {
            base: Duration::from_millis(100),
            cap: Duration::from_millis(1600),
            max_attempts: 5,
        },
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        cfg,
        host(),
        TestProvider::new(300),
        tx,
        cancel.clone(),
    ));
    let mut active_at = Vec::new();
    while active_at.len() < 5 {
        let ev = tokio::time::timeout(Duration::from_secs(15), rx.recv())
            .await
            .expect("events keep coming")
            .unwrap();
        if matches!(ev, HostEvent::Active { .. }) {
            active_at.push(Instant::now());
        }
    }
    let gaps: Vec<_> = active_at.windows(2).map(|w| w[1] - w[0]).collect();
    // Equal jitter: gap n is in [100*2^n/2, 100*2^n] ms plus handshake time.
    assert!(
        gaps[3] >= Duration::from_millis(350),
        "the fourth reconnect waits ~400-800 ms, gaps: {gaps:?}"
    );
    assert!(gaps[3] > gaps[0], "{gaps:?}");
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn identical_permanent_failures_are_surfaced_then_run_host_gives_up() {
    // relayOrigin mismatch: the relay claims an origin other than the one dialled.
    let f = Fake::start().await;
    f.state.cfg.lock().unwrap().relay_origin = Some(format!("{}/", f.cell_url));
    let cfg = HostConfig {
        max_permanent_failures: 3,
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(32);
    let r = tokio::time::timeout(
        Duration::from_secs(15),
        run_host(
            cfg,
            host(),
            TestProvider::new(300),
            tx,
            CancellationToken::new(),
        ),
    )
    .await
    .expect("run_host gives up");
    match r {
        Err(RelayError::Proof(ProofError::Transcript(f))) => assert_eq!(f, ["relayOrigin"]),
        other => panic!("{other:?}"),
    }
    let mut seen = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let HostEvent::PermanentFailure {
            kind, occurrences, ..
        } = ev
        {
            seen.push((kind, occurrences));
        }
    }
    assert_eq!(
        seen,
        [
            ("origin-mismatch", 1),
            ("origin-mismatch", 2),
            ("origin-mismatch", 3)
        ]
    );
    assert_eq!(f.conns().len(), 3, "exactly three dials");

    // assign 401/403 is permanent too.
    let f = Fake::start().await;
    f.script_assign(&[(401, None); 10]);
    let cfg = HostConfig {
        max_permanent_failures: 2,
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(32);
    let r = bounded(run_host(
        cfg,
        host(),
        TestProvider::new(300),
        tx,
        CancellationToken::new(),
    ))
    .await;
    assert!(matches!(r, Err(RelayError::AssignStatus(401))), "{r:?}");
    assert_eq!(f.assigns().len(), 2);
    assert!(matches!(
        rx.recv().await.unwrap(),
        HostEvent::PermanentFailure {
            kind: "assign-unauthorized",
            occurrences: 1,
            ..
        }
    ));
}

struct GarbageProvider;
impl TokenProvider for GarbageProvider {
    async fn token(&self) -> Result<String, TokenError> {
        Ok("not-a-jwt".into())
    }
}

#[tokio::test]
async fn a_malformed_token_is_permanent() {
    let f = Fake::start().await;
    // A zero window leaves the streak length (max_permanent_failures) as the only condition,
    // so the outcome does not depend on how long the attempts take.
    let cfg = HostConfig {
        time_based_failure_window: Duration::ZERO,
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(32);
    let r = bounded(run_host(
        cfg,
        host(),
        Arc::new(GarbageProvider),
        tx,
        CancellationToken::new(),
    ))
    .await;
    assert!(matches!(r, Err(RelayError::MalformedToken(_))), "{r:?}");
    assert!(matches!(
        rx.recv().await.unwrap(),
        HostEvent::PermanentFailure {
            kind: "malformed-token",
            ..
        }
    ));
    assert!(
        f.conns().is_empty(),
        "never dialled with a token it cannot read"
    );
}

#[test]
fn permanent_failure_classification() {
    let skew = RelayError::Proof(ProofError::ClockSkew { offset_ms: 99_000 });
    assert_eq!(skew.permanent_kind(), Some("clock-skew"));
    assert_eq!(
        RelayError::AssignStatus(403).permanent_kind(),
        Some("assign-unauthorized")
    );
    for transient in [
        RelayError::AssignStatus(500),
        RelayError::AssignExhausted(3),
        RelayError::Transport("x".into()),
        RelayError::HandshakeTimeout,
        RelayError::Token(TokenError("down".into())),
        RelayError::Proof(ProofError::Transcript(vec!["assignmentEpoch".into()])),
    ] {
        assert_eq!(transient.permanent_kind(), None, "{transient:?}");
    }
}

#[tokio::test]
async fn transient_failures_never_count_as_permanent() {
    let f = Fake::start().await;
    f.script_assign(&[(500, None); 3]);
    let cfg = HostConfig {
        max_permanent_failures: 2,
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        cfg,
        host(),
        TestProvider::new(300),
        tx,
        cancel.clone(),
    ));
    match rx.recv().await.unwrap() {
        HostEvent::Active { .. } => {}
        other => panic!("{other:?}"),
    }
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_full_events_channel_does_not_stall_the_session_and_drops_the_oldest_messages() {
    let f = Fake::start().await;
    let cfg = HostConfig {
        event_queue_capacity: 3,
        ..host_cfg(&f)
    };
    let (tx, mut rx) = mpsc::channel(1); // nobody reads for now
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
    f.command(Cmd::Ping(77));
    wait_until("pong while the events channel is full", || {
        f.conns()[0]
            .frames
            .contains(&json!({ "type": "pong", "t": 77 }))
    })
    .await;

    // Now read: Active first, then the newest messages in order; the oldest were dropped.
    assert!(matches!(rx.recv().await.unwrap(), HostEvent::Active { .. }));
    let mut got = Vec::new();
    while got.last() != Some(&9) {
        let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("newest message arrives")
            .unwrap();
        if let HostEvent::Message(v) = ev {
            got.push(v["n"].as_u64().unwrap());
        }
    }
    assert!(got.len() < 10, "oldest messages were dropped: {got:?}");
    assert!(got.windows(2).all(|w| w[0] < w[1]), "order kept: {got:?}");
    cancel.cancel();
    task.await.unwrap().unwrap();
}
