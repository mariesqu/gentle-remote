//! Host control client behaviour against the fake relay (see `common`).
mod common;

use std::{sync::Arc, time::Duration};

use common::{Cmd, Fake, TestProvider, wait_until};
use gentle_remote_relay::{
    Assignment, BackoffConfig, CloseReason, ControlConfig, ControlEvent, ControlSession,
    HostConfig, HostEvent, HostIdentity, RelayError, TokenIdentity, TransportPolicy, assign,
    backoff::{backoff_delay, refresh_delay},
    connect, http_client, run_host,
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

/// Default control config, allowed to talk plain http/ws to the loopback fake relay.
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

fn assignment(f: &Fake) -> Assignment {
    Assignment::new(f.cell_url.clone(), 7, "lease-secret-1")
}

async fn open(
    f: &Fake,
    provider: &Arc<TestProvider>,
    resume: Option<gentle_remote_relay::ResumeState>,
    cfg: &ControlConfig,
    cancel: &CancellationToken,
) -> Result<ControlSession<TestProvider>, RelayError> {
    let host = HostIdentity::from_secret([3u8; 32]);
    let mut resume = resume;
    connect(
        &host,
        &assignment(f),
        Arc::clone(provider),
        &mut resume,
        cfg,
        cancel,
    )
    .await
}

/// Runs the session in a task, forwarding events; returns the session when it closes.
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

// ---- backoff and refresh schedule (pure) ----

#[test]
fn backoff_is_exponential_capped_and_jittered_within_half_to_full() {
    let cfg = BackoffConfig {
        base: Duration::from_secs(1),
        cap: Duration::from_secs(10),
        max_attempts: 8,
    };
    for (attempt, full) in [
        (0, 1.0),
        (1, 2.0),
        (2, 4.0),
        (3, 8.0),
        (4, 10.0),
        (30, 10.0),
    ] {
        let lo = backoff_delay(&cfg, attempt, 0.0).as_secs_f64();
        let hi = backoff_delay(&cfg, attempt, 1.0).as_secs_f64();
        assert!(
            (lo - full / 2.0).abs() < 1e-9 && (hi - full).abs() < 1e-9,
            "attempt {attempt}: {lo}..{hi}"
        );
        let mid = backoff_delay(&cfg, attempt, 0.5).as_secs_f64();
        assert!(lo < mid && mid < hi);
    }
}

#[test]
fn refresh_fires_between_60_and_120_seconds_before_exp_by_default() {
    let cfg = ControlConfig::default();
    assert_eq!(
        (cfg.refresh_lead_min, cfg.refresh_lead_max),
        (Duration::from_secs(60), Duration::from_secs(120))
    );
    let now_ms = 1_000_000u64;
    let exp = now_ms / 1000 + 300; // 300 s token
    let early = refresh_delay(exp, now_ms, cfg.refresh_lead_min, cfg.refresh_lead_max, 1.0);
    let late = refresh_delay(exp, now_ms, cfg.refresh_lead_min, cfg.refresh_lead_max, 0.0);
    assert_eq!(early, Duration::from_secs(180));
    assert_eq!(late, Duration::from_secs(240));
    // Already inside the window: refresh immediately.
    assert_eq!(
        refresh_delay(
            exp,
            exp * 1000 - 30_000,
            cfg.refresh_lead_min,
            cfg.refresh_lead_max,
            0.5
        ),
        Duration::ZERO
    );
}

// ---- /v1/assign ----

#[tokio::test]
async fn assign_retries_503_and_429_with_a_fresh_token_each_time_then_succeeds() {
    let f = Fake::start().await;
    f.script_assign(&[(503, None), (429, Some(0)), (200, None)]);
    let provider = TestProvider::new(300);
    let a = assign(
        &http_client(),
        &f.director,
        provider.as_ref(),
        "hostid",
        true,
        &fast_backoff(),
        &loopback(),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        (a.cell_url.as_str(), a.assignment_epoch),
        (f.cell_url.as_str(), 7)
    );
    let reqs = f.assigns();
    assert_eq!(reqs.len(), 3);
    assert_eq!(
        reqs[0].body,
        json!({ "v": 1, "relayHostId": "hostid", "reconnect": true })
    );
    let tokens: std::collections::HashSet<_> =
        reqs.iter().map(|r| r.authorization.clone()).collect();
    assert_eq!(tokens.len(), 3, "a fresh token per attempt");
    assert!(reqs.iter().all(|r| r.authorization.starts_with("Bearer ")));
    assert_eq!(provider.calls(), 3);
    assert!(
        !format!("{a:?}").contains("lease-secret-1"),
        "lease is redacted in Debug"
    );
}

#[tokio::test]
async fn assign_first_time_omits_reconnect_and_honours_retry_after() {
    let f = Fake::start().await;
    f.script_assign(&[(503, Some(1))]);
    let provider = TestProvider::new(300);
    let cfg = BackoffConfig {
        base: Duration::from_millis(5),
        cap: Duration::from_secs(5),
        max_attempts: 3,
    };
    let t0 = std::time::Instant::now();
    assign(
        &http_client(),
        &f.director,
        provider.as_ref(),
        "hostid",
        false,
        &cfg,
        &loopback(),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(
        t0.elapsed() >= Duration::from_millis(990),
        "Retry-After: 1 was waited out, took {:?}",
        t0.elapsed()
    );
    assert_eq!(
        f.assigns()[0].body,
        json!({ "v": 1, "relayHostId": "hostid" })
    );
}

#[tokio::test]
async fn assign_gives_up_after_max_attempts_and_fails_fast_on_other_statuses() {
    let f = Fake::start().await;
    f.script_assign(&[(503, None); 3]);
    let cfg = BackoffConfig {
        max_attempts: 3,
        ..fast_backoff()
    };
    let provider = TestProvider::new(300);
    let err = assign(
        &http_client(),
        &f.director,
        provider.as_ref(),
        "h",
        false,
        &cfg,
        &loopback(),
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RelayError::AssignExhausted(3)), "{err:?}");
    assert_eq!(f.assigns().len(), 3);

    f.script_assign(&[(401, None)]);
    let err = assign(
        &http_client(),
        &f.director,
        provider.as_ref(),
        "h",
        false,
        &cfg,
        &loopback(),
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RelayError::AssignStatus(401)), "{err:?}");
    assert_eq!(f.assigns().len(), 4, "401 is not retried");
}

#[tokio::test]
async fn assign_backoff_is_cancellable() {
    let f = Fake::start().await;
    f.script_assign(&[(503, Some(30)); 2]);
    let cfg = BackoffConfig {
        base: Duration::from_secs(30),
        cap: Duration::from_secs(30),
        max_attempts: 5,
    };
    let cancel = CancellationToken::new();
    let c2 = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        c2.cancel();
    });
    let provider = TestProvider::new(300);
    let t0 = std::time::Instant::now();
    let err = assign(
        &http_client(),
        &f.director,
        provider.as_ref(),
        "h",
        false,
        &cfg,
        &loopback(),
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RelayError::Cancelled));
    assert!(t0.elapsed() < Duration::from_secs(5));
}

// ---- control handshake ----

#[tokio::test]
async fn hello_headers_and_active_state() {
    let f = Fake::start().await;
    let provider = TestProvider::new(300);
    let host = HostIdentity::from_secret([3u8; 32]);
    let s = open(&f, &provider, None, &ctl(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(s.generation(), 1);
    assert!(!s.rebound());

    let c = &f.conns()[0];
    assert_eq!(c.path, "/v1/host/control");
    assert!(c.authorization.starts_with("Bearer "));
    assert_eq!(c.capabilities, "pending-conn-details");
    assert_eq!(c.lease, "lease-secret-1");
    assert!(c.active && !c.challenge_rejected);
    let hello = c.hello.as_object().unwrap();
    let mut keys: Vec<_> = hello.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "appVersion",
            "assignmentEpoch",
            "hostPublicKeyB64",
            "relayHostId",
            "type",
            "v"
        ]
    );
    assert_eq!(hello["relayHostId"], host.relay_host_id());
    assert_eq!(hello["assignmentEpoch"], 7);
    assert_eq!(hello["v"], 1);
    s.shutdown().await;
}

#[tokio::test]
async fn relay_origin_is_compared_by_exact_bytes_against_the_dialled_cell_url() {
    for variant in ["/", "#"] {
        let f = Fake::start().await;
        // The relay claims an origin that differs from the dialled one only by a suffix.
        f.state.cfg.lock().unwrap().relay_origin = Some(format!("{}{variant}", f.cell_url));
        let err = open(
            &f,
            &TestProvider::new(300),
            None,
            &ctl(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        match err {
            RelayError::Proof(p) => {
                assert_eq!(p.to_string(), "transcript mismatch in: relayOrigin")
            }
            other => panic!("expected a proof rejection, got {other:?}"),
        }
        wait_until("relay sees the rejection", || {
            f.conns()[0].challenge_rejected
        })
        .await;
        assert!(!f.conns()[0].active);
    }
}

#[tokio::test]
async fn ping_is_answered_with_pong_carrying_the_same_timestamp() {
    let f = Fake::start().await;
    let s = open(
        &f,
        &TestProvider::new(300),
        None,
        &ctl(),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let (mut rx, h) = drive(s);
    f.command(Cmd::Ping(123_456));
    wait_until("pong", || {
        f.conns()[0]
            .frames
            .contains(&json!({ "type": "pong", "t": 123_456 }))
    })
    .await;
    // Non-heartbeat frames are surfaced to the caller (the T5 seam).
    f.command(Cmd::Text(
        json!({ "type": "connection-open", "connId": "c1" }).to_string(),
    ));
    match rx.recv().await.unwrap() {
        ControlEvent::Message(v) => assert_eq!(v["type"], "connection-open"),
        other => panic!("{other:?}"),
    }
    f.command(Cmd::Close(4503));
    assert!(matches!(
        rx.recv().await.unwrap(),
        ControlEvent::Closed(CloseReason::Remote {
            code: Some(4503),
            ..
        })
    ));
    h.await.unwrap();
}

#[tokio::test]
async fn silence_beyond_the_timeout_closes_the_session() {
    let f = Fake::start().await;
    let cfg = ControlConfig {
        silence_timeout: Duration::from_millis(300),
        ..ctl()
    };
    let s = open(
        &f,
        &TestProvider::new(300),
        None,
        &cfg,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let (mut rx, _h) = drive(s);
    assert!(matches!(
        rx.recv().await.unwrap(),
        ControlEvent::Closed(CloseReason::SilenceTimeout)
    ));
}

#[tokio::test]
async fn an_oversize_control_frame_is_refused() {
    let f = Fake::start().await;
    let s = open(
        &f,
        &TestProvider::new(300),
        None,
        &ctl(),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let (mut rx, _h) = drive(s);
    f.command(Cmd::Text("x".repeat(1024 * 1024 + 1)));
    assert!(matches!(
        rx.recv().await.unwrap(),
        ControlEvent::Closed(CloseReason::Transport(_))
    ));
}

// ---- auth refresh ----

fn refresh_cfg() -> ControlConfig {
    // 3 s tokens refreshed 1.5 s before exp: fires within ~1.5 s.
    ControlConfig {
        refresh_lead_min: Duration::from_millis(1500),
        refresh_lead_max: Duration::from_millis(1500),
        refresh_retry: Duration::from_millis(100),
        refresh_min_interval: Duration::from_millis(100),
        ..ctl()
    }
}

fn refresh_frames(f: &Fake) -> Vec<Value> {
    f.conns()[0]
        .frames
        .iter()
        .filter(|v| v["type"] == "auth-refresh")
        .cloned()
        .collect()
}

#[tokio::test]
async fn auth_refresh_carries_a_fresh_token_with_identical_identity_before_exp() {
    let f = Fake::start().await;
    let provider = TestProvider::new(3);
    let s = open(
        &f,
        &provider,
        None,
        &refresh_cfg(),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let first =
        TokenIdentity::parse(f.conns()[0].authorization.strip_prefix("Bearer ").unwrap()).unwrap();
    let (_rx, _h) = drive(s);
    wait_until("auth-refresh", || !refresh_frames(&f).is_empty()).await;
    let frame = &refresh_frames(&f)[0];
    assert_eq!(
        frame.as_object().unwrap().len(),
        2,
        "only type and relayJwt"
    );
    let jwt = frame["relayJwt"].as_str().unwrap();
    assert_ne!(
        jwt,
        f.conns()[0].authorization.strip_prefix("Bearer ").unwrap(),
        "a fresh token"
    );
    let refreshed = TokenIdentity::parse(jwt).unwrap();
    assert!(refreshed.same_identity(&first) && refreshed.exp >= first.exp);
    assert!(f.conns()[0].close.is_none(), "socket stays open");
}

#[tokio::test]
async fn a_failed_token_fetch_is_retried_and_a_refresh_with_changed_identity_is_never_sent() {
    // Fetch failure then success.
    let f = Fake::start().await;
    let provider = TestProvider::new(3);
    let s = open(
        &f,
        &provider,
        None,
        &refresh_cfg(),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    provider
        .fail_next
        .store(2, std::sync::atomic::Ordering::SeqCst);
    let (_rx, _h) = drive(s);
    wait_until("auth-refresh after failures", || {
        !refresh_frames(&f).is_empty()
    })
    .await;
    assert!(provider.calls() >= 4);

    // Changed subject: closed, nothing sent.
    let f = Fake::start().await;
    let provider = TestProvider::with_sub(3, |n| format!("user-{n}"));
    let s = open(
        &f,
        &provider,
        None,
        &refresh_cfg(),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let (mut rx, _h) = drive(s);
    assert!(matches!(
        rx.recv().await.unwrap(),
        ControlEvent::Closed(CloseReason::RefreshIdentityChanged)
    ));
    assert!(refresh_frames(&f).is_empty());
    wait_until("relay sees close", || f.conns()[0].close.is_some()).await;
}

// ---- rebind and resume secret ----

#[tokio::test]
async fn rebind_sends_previous_generation_and_secret_and_is_consumed() {
    let f = Fake::start().await;
    let provider = TestProvider::new(300);
    let cancel = CancellationToken::new();
    let mut s = open(&f, &provider, None, &ctl(), &cancel).await.unwrap();
    let state = s.take_resume_state().unwrap();
    assert!(s.take_resume_state().is_none());
    assert_eq!(state.generation(), 1);
    let secret = f.conns()[0].secret_sent_by_relay.clone();
    assert!(
        !format!("{state:?}").contains(&secret),
        "resume state is redacted in Debug"
    );
    assert!(!format!("{s:?}").contains(&secret));
    f.command(Cmd::Drop);

    let s2 = open(&f, &provider, Some(state), &ctl(), &cancel)
        .await
        .unwrap();
    assert!(s2.rebound());
    assert_eq!(s2.generation(), 2);
    let hello = &f.conns()[1].hello;
    assert_eq!(hello["previousGeneration"], 1);
    assert_eq!(hello["controlResumeSecret"], secret.as_str());
    assert!(f.conns()[1].active);
}

#[tokio::test]
async fn refused_rebind_falls_back_to_one_plain_hello_and_drops_the_secret() {
    let f = Fake::start().await;
    let provider = TestProvider::new(300);
    let cancel = CancellationToken::new();
    let mut s = open(&f, &provider, None, &ctl(), &cancel).await.unwrap();
    let state = s.take_resume_state().unwrap();
    let old_secret = f.conns()[0].secret_sent_by_relay.clone();
    f.state.cfg.lock().unwrap().accept_rebind = false; // e.g. relay process restarted

    let s2 = open(&f, &provider, Some(state), &ctl(), &cancel)
        .await
        .unwrap();
    assert!(!s2.rebound(), "this is a fresh session, not a rebind");
    let conns = f.conns();
    assert_eq!(
        conns.len(),
        3,
        "first session, refused rebind attempt, plain hello"
    );
    assert_eq!(conns[1].hello["controlResumeSecret"], old_secret.as_str());
    assert!(
        conns[1].challenge_rejected,
        "host refused the mismatching transcript"
    );
    let plain = conns[2].hello.as_object().unwrap();
    assert!(
        !plain.contains_key("controlResumeSecret") && !plain.contains_key("previousGeneration")
    );
    assert!(conns[2].active);
    assert_ne!(
        conns[2].authorization, conns[1].authorization,
        "fresh token per dial"
    );
}

// ---- cancellation, shutdown and the supervisor ----

#[tokio::test]
async fn cancellation_closes_gracefully_with_a_normal_close_frame() {
    let f = Fake::start().await;
    let cancel = CancellationToken::new();
    let s = open(&f, &TestProvider::new(300), None, &ctl(), &cancel)
        .await
        .unwrap();
    let (mut rx, _h) = drive(s);
    cancel.cancel();
    assert!(matches!(
        rx.recv().await.unwrap(),
        ControlEvent::Closed(CloseReason::Cancelled)
    ));
    wait_until("relay saw close", || f.conns()[0].close.is_some()).await;
    assert_eq!(f.conns()[0].close.as_ref().unwrap().0, 1000);
}

#[tokio::test]
async fn cancellation_during_the_handshake_returns_cancelled() {
    let f = Fake::start().await;
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = open(&f, &TestProvider::new(300), None, &ctl(), &cancel)
        .await
        .unwrap_err();
    assert!(matches!(err, RelayError::Cancelled));
}

#[tokio::test]
async fn supervisor_reconnects_rebinds_on_the_same_relay_and_shuts_down_gracefully() {
    let f = Fake::start().await;
    let cfg = host_cfg(&f);
    let (tx, mut rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        cfg,
        Arc::new(HostIdentity::from_secret([3u8; 32])),
        TestProvider::new(300),
        tx,
        cancel.clone(),
    ));

    match rx.recv().await.unwrap() {
        HostEvent::Active {
            generation: 1,
            rebound: false,
            ..
        } => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(
        f.assigns()[0].body,
        json!({ "v": 1, "relayHostId": HostIdentity::from_secret([3u8; 32]).relay_host_id() })
    );
    f.command(Cmd::Text(
        json!({ "type": "drain", "graceMs": 1 }).to_string(),
    ));
    assert!(matches!(rx.recv().await.unwrap(), HostEvent::Message(v) if v["type"] == "drain"));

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
        other => panic!("{other:?}"),
    }
    assert_eq!(
        f.assigns()[1].body["reconnect"],
        true,
        "reconnects declare themselves"
    );
    assert_eq!(f.conns()[1].hello["previousGeneration"], 1);

    cancel.cancel();
    assert!(matches!(
        rx.recv().await.unwrap(),
        HostEvent::Disconnected(CloseReason::Cancelled)
    ));
    task.await.unwrap().unwrap();
    wait_until("relay saw close", || f.conns()[1].close.is_some()).await;
    assert_eq!(f.conns()[1].close.as_ref().unwrap().0, 1000);
}

#[test]
fn host_identity_debug_never_prints_the_secret_key() {
    let host = HostIdentity::from_secret([3u8; 32]);
    let dbg = format!("{host:?}");
    assert!(dbg.contains(host.relay_host_id()));
    assert!(!dbg.contains("[3, 3") && !dbg.contains("AwMD") && !dbg.contains("0303"));
}
