//! Host relay client against the UNMODIFIED pinned Orca relay, with our issuer minting every token.
//! All tests are `#[ignore]`: run them with `cargo test -p gentle-remote-relay-it -- --ignored`
//! (see README.md for the one-time relay build). With `RELAY_IT_TARGET=compose|remote` the same
//! tests run against an external deployment; tests it cannot support skip with a logged reason.
mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

// `Fixture` here is the target-aware rig (native relay or external deployment).
use common::{
    KeyProvider, Need, Rig as Fixture, host_config, spawn_host, unix_now, unsupported, within,
};
use futures_util::{SinkExt, StreamExt};
use gentle_remote_issuer::DEFAULT_TTL_SECS;
use gentle_remote_relay::{
    BackoffConfig, CloseReason, ControlConfig, ControlEvent, ControlSession, HostEvent,
    HostIdentity, RelayError, TransportPolicy, assign, connect, http_client,
};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};
use tokio_util::sync::CancellationToken;

const MIB: usize = 1024 * 1024;

fn loopback() -> TransportPolicy {
    common::transport()
}

// ---- register and active ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build; see README.md"]
async fn register_and_active_with_our_issuer() {
    require_env!();
    let fx = Fixture::start().await;
    let provider = fx.provider(DEFAULT_TTL_SECS);
    let mut host = fx.spawn(&provider);
    match host.active(60).await {
        HostEvent::Active {
            generation,
            rebound,
            active_conn_ids,
            pending_conns,
        } => {
            assert!(generation >= 1);
            assert!(!rebound, "first session is a fresh hello");
            assert!(active_conn_ids.is_empty() && pending_conns.is_empty());
        }
        other => panic!("{other:?}"),
    }
    match fx.keystore().await {
        Some(store) => {
            let kid = store.load().unwrap().active_kid(unix_now()).unwrap();
            assert_eq!(provider.minted()[0], kid, "the relay accepted our key");
        }
        None => assert!(
            !provider.minted()[0].is_empty(),
            "the relay accepted a token carrying a kid (no key file to compare it with)"
        ),
    }
    assert_eq!(fx.ready().await, Some(200));
    host.shutdown().await;
}

// ---- heartbeat ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build; takes ~40 s"]
async fn heartbeat_pings_keep_the_session_alive() {
    require_env!();
    let fx = Fixture::start().await;
    let provider = fx.provider(DEFAULT_TTL_SECS);
    let mut cfg = host_config(&fx.origin);
    // Anything the relay sends resets the silence timer; only its 15 s pings can keep this alive.
    cfg.control.silence_timeout = Duration::from_secs(20);
    let mut host = spawn_host(cfg, &fx.identity, &provider);
    host.active(60).await;
    tokio::time::sleep(Duration::from_secs(36)).await;
    while let Ok(ev) = host.rx.try_recv() {
        assert!(
            !matches!(ev, HostEvent::Disconnected(_)),
            "session dropped while pinged: {ev:?}\n{}",
            fx.log_tail(20).await
        );
    }
    host.shutdown().await;
}

// ---- auth refresh ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build; takes ~90 s"]
async fn auth_refresh_keeps_a_short_lived_token_session_past_its_expiry() {
    require_env!();
    let fx = Fixture::start().await;
    // 10 s tokens refreshed 5 s before exp. Without refresh the relay closes at exp + 60 s.
    let provider = fx.provider(10);
    let mut cfg = host_config(&fx.origin);
    cfg.control.refresh_lead_min = Duration::from_secs(5);
    cfg.control.refresh_lead_max = Duration::from_secs(5);
    cfg.control.refresh_min_interval = Duration::from_secs(2);
    let mut host = spawn_host(cfg, &fx.identity, &provider);
    host.active(60).await;
    tokio::time::sleep(Duration::from_secs(85)).await;
    while let Ok(ev) = host.rx.try_recv() {
        assert!(
            !matches!(ev, HostEvent::Disconnected(_)),
            "session dropped despite refresh: {ev:?}\n{}",
            fx.log_tail(20).await
        );
    }
    let minted = provider.minted().len();
    assert!(minted >= 10, "token refreshed repeatedly: {minted} tokens");
    host.shutdown().await;
}

// ---- reconnect after relay restart: rebind refused -> fresh hello ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn relay_restart_refuses_the_rebind_and_the_host_falls_back_to_a_fresh_hello() {
    require_env!();
    if unsupported(
        "relay_restart_refuses_the_rebind_and_the_host_falls_back_to_a_fresh_hello",
        Need::Restart,
    ) {
        return;
    }
    let mut fx = Fixture::start().await;
    let provider = fx.provider(DEFAULT_TTL_SECS);
    let mut host = fx.spawn(&provider);
    host.active(60).await;

    if let Some(relay) = fx.relay.as_mut() {
        relay.kill().await;
        host.until(30, "Disconnected after the relay died", |e| {
            matches!(e, HostEvent::Disconnected(_))
        })
        .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        // restart() returns once the relay is ready again (its own window is READY_WINDOW); the
        // host keeps retrying meanwhile (see host_config) and reconnects within one backoff cap.
        relay.restart().await;
    } else {
        // External: RELAY_IT_RESTART_CMD kills the relay (same data volume) and returns once it
        // is healthy again; the Disconnected event is buffered by then.
        fx.restart_external().await;
        host.until(30, "Disconnected after the relay died", |e| {
            matches!(e, HostEvent::Disconnected(_))
        })
        .await;
    }

    match host.active(45).await {
        HostEvent::Active { rebound, .. } => assert!(
            !rebound,
            "a restarted relay has no session to rebind: plain hello expected"
        ),
        other => panic!("{other:?}"),
    }
    host.shutdown().await;
}

// ---- network drop (relay stays up) ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn a_network_drop_is_survived_by_reconnecting() {
    require_env!();
    if unsupported("a_network_drop_is_survived_by_reconnecting", Need::Proxy) {
        return;
    }
    let fx = Fixture::start_with_proxy().await;
    let provider = fx.provider(DEFAULT_TTL_SECS);
    let mut host = fx.spawn(&provider);
    let first = host.active(60).await;
    let HostEvent::Active { generation: g1, .. } = first else {
        panic!("{first:?}")
    };

    fx.sever();
    host.until(30, "Disconnected after the drop", |e| {
        matches!(e, HostEvent::Disconnected(_))
    })
    .await;
    match host.active(90).await {
        HostEvent::Active {
            generation,
            rebound,
            ..
        } => {
            eprintln!(
                "network drop: first generation {g1}, then generation {generation} rebound={rebound}"
            );
            assert!(
                rebound,
                "the relay process kept the session, so the rebind must be accepted"
            );
            assert!(generation >= g1);
        }
        other => panic!("{other:?}"),
    }
    host.shutdown().await;
}

// ---- isolated wrong-purpose token ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn a_token_with_only_the_purpose_claim_wrong_is_refused() {
    require_env!();
    if unsupported(
        "a_token_with_only_the_purpose_claim_wrong_is_refused",
        Need::KeyFile,
    ) {
        return;
    }
    let fx = Fixture::start().await;
    let store = fx.keystore().await.expect("key store");
    let good = fx.provider(DEFAULT_TTL_SECS);
    let bad = KeyProvider::with_purpose(&store, &fx.identity, 300, "mobile-sync");
    let cancel = CancellationToken::new();
    let origin = fx.origin.clone();
    let rid = fx.identity.relay_host_id().to_owned();

    // Same key, same claims, same host: only `purpose` differs, so the 401 isolates that check.
    let ok = assign(
        &http_client(),
        &origin,
        good.as_ref(),
        &rid,
        false,
        &BackoffConfig::default(),
        &loopback(),
        &cancel,
    )
    .await
    .expect("the correct purpose is accepted");
    let kid = store.load().unwrap().active_kid(unix_now()).unwrap();
    let jwks = store.load().unwrap().jwks(unix_now());
    assert!(jwks.to_string().contains(&kid), "signed by a published key");

    // Distinct hosts avoid the per-host assign rate limit between the two calls.
    let other = Arc::new(HostIdentity::generate());
    let bad_other = KeyProvider::with_purpose(&store, &other, 300, "mobile-sync");
    let err = assign(
        &http_client(),
        &origin,
        bad_other.as_ref(),
        other.relay_host_id(),
        false,
        &BackoffConfig::default(),
        &loopback(),
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RelayError::AssignStatus(401)), "{err:?}");
    assert_eq!(bad_other.minted()[0], kid, "wrong purpose, right key");

    // The control upgrade refuses it too (HTTP 401) while the good token connects.
    let err = connect(
        &fx.identity,
        &ok,
        Arc::clone(&bad),
        &mut None,
        &ControlConfig {
            transport: loopback(),
            ..ControlConfig::default()
        },
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, RelayError::HttpAnswer { status: 401, .. }),
        "{err:?}"
    );
    let s = connect(
        &fx.identity,
        &ok,
        good,
        &mut None,
        &ControlConfig {
            transport: loopback(),
            ..ControlConfig::default()
        },
        &cancel,
    )
    .await
    .expect("the correct purpose connects");
    s.shutdown().await;
}

// ---- data path: oversize frame closes the splice with 4408 ----

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn ws_connect(url: &str) -> Ws {
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(64 * MIB))
        .max_frame_size(Some(64 * MIB));
    within(
        15,
        "websocket connect",
        connect_async_with_config(url, Some(cfg), true),
    )
    .await
    .unwrap_or_else(|e| panic!("ws connect {url}: {e}"))
    .0
}

fn ws_url(origin: &str, path: &str) -> String {
    format!("{}{path}", origin.replacen("http", "ws", 1))
}

async fn next_message(s: &mut ControlSession<KeyProvider>, want: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match s.next_event().await {
                ControlEvent::Message(v) if v["type"] == want => return v,
                ControlEvent::Message(v) if v["type"] == "control-error" => {
                    panic!("control-error {} while waiting for {want}", v["code"])
                }
                ControlEvent::Message(_) => {}
                ControlEvent::Closed(r) => panic!("control closed while waiting for {want}: {r:?}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {want}"))
}

/// invite -> phone connects -> `conn-open` -> host data leg -> spliced pair (phone, host).
async fn splice(
    origin: &str,
    host_id: &str,
    s: &mut ControlSession<KeyProvider>,
    n: u32,
) -> (Ws, Ws) {
    s.send(&json!({ "type": "invite-create", "reqId": format!("r{n}"), "relayDeviceId": format!("dev-it-{n}") }))
        .await
        .unwrap();
    let invite = next_message(s, "invite-created").await;
    let credential = invite["inviteToken"]
        .as_str()
        .expect("inviteToken")
        .to_owned();
    let url = ws_url(origin, &format!("/v1/connect/{host_id}"));
    let phone = tokio::spawn(async move {
        let mut ws = ws_connect(&url).await;
        within(
            15,
            "phone relay-auth send",
            ws.send(Message::text(
                json!({ "type": "relay-auth", "v": 1, "mode": "connect", "credential": credential })
                    .to_string(),
            )),
        )
        .await
        .unwrap();
        let hello = within(30, "relay-hello on the phone leg", ws.next())
            .await
            .expect("relay-hello")
            .expect("relay-hello");
        assert!(
            hello.is_text(),
            "relay-hello arrives once the host data leg is attached"
        );
        ws
    });
    let open = next_message(s, "conn-open").await;
    let conn_id = open["connId"].as_str().expect("connId");
    let mut data = ws_connect(&ws_url(origin, &format!("/v1/host/data/{conn_id}"))).await;
    within(15, "host-data-auth send", data.send(Message::text(
        json!({ "type": "host-data-auth", "v": 1, "connTicket": open["connTicket"], "generation": s.generation() })
            .to_string(),
    )))
    .await
    .unwrap();
    let phone = within(35, "phone leg handshake", phone)
        .await
        .expect("phone leg");
    (phone, data)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn an_oversize_frame_on_the_data_path_closes_the_splice_with_4408() {
    require_env!();
    let fx = Fixture::start().await;
    let provider = fx.provider(DEFAULT_TTL_SECS);
    let cancel = CancellationToken::new();
    let a = assign(
        &http_client(),
        &fx.origin,
        provider.as_ref(),
        fx.identity.relay_host_id(),
        false,
        &BackoffConfig::default(),
        &loopback(),
        &cancel,
    )
    .await
    .unwrap();
    let mut session = connect(
        &fx.identity,
        &a,
        Arc::clone(&provider),
        &mut None,
        &ControlConfig {
            transport: loopback(),
            ..ControlConfig::default()
        },
        &cancel,
    )
    .await
    .unwrap();
    let rid = fx.identity.relay_host_id().to_owned();

    // At the limit: 8 MiB passes untouched.
    let (mut phone, mut data) = splice(&fx.origin, &rid, &mut session, 1).await;
    within(
        30,
        "phone sends 8 MiB",
        phone.send(Message::Binary(vec![0x61; 8 * MIB].into())),
    )
    .await
    .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(20), data.next())
        .await
        .expect("frame forwarded")
        .expect("host data open")
        .expect("no error");
    assert!(
        matches!(&got, Message::Binary(b) if b.len() == 8 * MIB),
        "8 MiB passes"
    );
    drop((phone, data));

    // One byte over: the relay kills the whole splice with 4408 (PEER_DROPPED).
    let (mut phone, mut data) = splice(&fx.origin, &rid, &mut session, 2).await;
    let _ = within(
        30,
        "phone sends 8 MiB + 1",
        phone.send(Message::Binary(vec![0x61; 8 * MIB + 1].into())),
    )
    .await;
    let mut closed = None;
    let phone_side = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(m) = phone.next().await {
            match m {
                Ok(Message::Close(f)) => {
                    closed = f.map(|f| u16::from(f.code));
                    return;
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    })
    .await;
    assert!(phone_side.is_ok(), "the relay closed the phone leg");
    // The sender is closed by the relay's own 8 MiB frame limit (1009); its peer is told 4408.
    assert!(
        matches!(closed, Some(1009) | None),
        "sender leg: {closed:?}"
    );
    let host_side = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match data.next().await {
                Some(Ok(Message::Close(f))) => return f.map(|f| u16::from(f.code)),
                Some(Ok(_)) => {}
                Some(Err(_)) | None => return None,
            }
        }
    })
    .await
    .expect("the host data leg is closed too");
    eprintln!("oversize: phone leg closed {closed:?}, host leg closed {host_side:?}");
    assert_eq!(
        host_side,
        Some(4408),
        "the peer leg is closed with PEER_DROPPED"
    );
    // The control session survives a splice kill.
    let ping_ok = tokio::time::timeout(Duration::from_millis(500), session.next_event()).await;
    assert!(
        !matches!(ping_ok, Ok(ControlEvent::Closed(_))),
        "control session stays open"
    );
    session.shutdown().await;
}

// ---- issuer key rotation without re-pairing the host ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build; takes ~70 s (the relay refetches JWKS at most every 30 s)"]
async fn issuer_key_rotation_needs_no_host_re_pairing() {
    require_env!();
    if unsupported("issuer_key_rotation_needs_no_host_re_pairing", Need::Rotate) {
        return;
    }
    let fx = Fixture::start().await;
    let provider = fx.provider(10);
    let mut cfg = host_config(&fx.origin);
    cfg.control.refresh_lead_min = Duration::from_secs(5);
    cfg.control.refresh_lead_max = Duration::from_secs(5);
    cfg.control.refresh_min_interval = Duration::from_secs(2);
    let mut host = spawn_host(cfg.clone(), &fx.identity, &provider);
    host.active(60).await;
    // The key that signed the first token is the active one.
    let kid1 = provider.minted()[0].clone();

    // Publish a new key now; it signs only after the relay's JWKS refetch cooldown has passed.
    let rot_kid = fx.rotate(40).await;
    assert_ne!(rot_kid, kid1);
    let deadline = Instant::now() + Duration::from_secs(80);
    while !provider.minted().contains(&rot_kid) {
        assert!(Instant::now() < deadline, "the new key never signed");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // A refresh signed by the new key must be accepted by the relay on the same session.
    tokio::time::sleep(Duration::from_secs(12)).await;
    while let Ok(ev) = host.rx.try_recv() {
        assert!(
            !matches!(ev, HostEvent::Disconnected(_)),
            "refresh with the rotated key was refused: {ev:?}\n{}",
            fx.log_tail(20).await
        );
    }
    host.shutdown().await;

    // A brand new session with the same host identity (no re-pairing) authenticates with the new key.
    let before = provider.minted().len();
    let mut again = spawn_host(cfg, &fx.identity, &provider);
    again.active(90).await;
    assert_eq!(
        provider.minted()[before],
        rot_kid,
        "dialled with the rotated key"
    );
    again.shutdown().await;
}

// ---- clean shutdown ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn clean_shutdown_closes_the_control_socket_and_returns_ok() {
    require_env!();
    let fx = Fixture::start().await;
    let provider = fx.provider(DEFAULT_TTL_SECS);
    let mut host = fx.spawn(&provider);
    host.active(60).await;
    let t0 = Instant::now();
    host.cancel.cancel();
    let ev = host
        .until(10, "Disconnected(Cancelled)", |e| {
            matches!(e, HostEvent::Disconnected(_))
        })
        .await;
    assert!(
        matches!(ev, HostEvent::Disconnected(CloseReason::Cancelled)),
        "{ev:?}"
    );
    let r = tokio::time::timeout(Duration::from_secs(10), host.task)
        .await
        .expect("returns")
        .expect("task");
    assert!(r.is_ok(), "{r:?}");
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    assert_eq!(fx.ready().await, Some(200));
    if fx.relay.is_none() && common::target().is_some_and(|t| t.log_cmd.is_none()) {
        // Only the log assertion is skipped; everything above ran.
        common::note_skip(
            "clean_shutdown_closes_the_control_socket_and_returns_ok",
            common::target().map(|t| t.mode).unwrap(),
            "relay-log assertion (code=1000 host shutdown) needs RELAY_IT_RELAY_LOG_CMD; the rest ran",
        );
        return;
    }
    // The relay itself saw a normal close of THIS host, not a dropped connection and not some
    // other host's close: its log line is tagged with a digest of the relay host id.
    let digest = common::host_log_digest(fx.identity.relay_host_id()).await;
    let (poll, window) = if fx.relay.is_some() {
        (Duration::from_millis(100), Duration::from_secs(5))
    } else {
        (Duration::from_secs(1), Duration::from_secs(20))
    };
    let seen = async {
        while !common::shutdown_logged(&fx.log().await, &digest) {
            tokio::time::sleep(poll).await;
        }
    };
    assert!(
        tokio::time::timeout(window, seen).await.is_ok(),
        "relay log shows code=1000 host shutdown for host={digest}:\n{}",
        fx.log_tail(12).await
    );
}

// ---- harness self-tests (hermetic: no relay needed, run in a plain `cargo test`) ----

#[test]
fn a_skipped_prerequisite_fails_unless_skipping_is_explicitly_allowed() {
    use common::skip_allowed;
    assert!(!skip_allowed(None, None), "default: fail loudly");
    assert!(skip_allowed(Some("1"), None));
    assert!(skip_allowed(Some("true"), None));
    for not_true in ["0", "", "false", "yes", "TRUE", "2"] {
        assert!(
            !skip_allowed(Some(not_true), None),
            "ALLOW_SKIP={not_true:?}"
        );
    }
    // RELAY_IT_REQUIRE (strict) wins; only "1" and "true" count as strict.
    assert!(!skip_allowed(Some("1"), Some("1")));
    assert!(!skip_allowed(Some("true"), Some("true")));
    assert!(skip_allowed(Some("1"), Some("0")));
    assert!(skip_allowed(Some("1"), Some("")));
}

#[test]
fn the_real_early_exit_error_is_classified_through_the_production_builder() {
    let race = common::exited_early_error(
        "exit status: 1",
        "Error: listen EADDRINUSE: address already in use 127.0.0.1:4000",
    );
    assert!(common::is_port_race(&race), "{race}");
    let other = common::exited_early_error("exit status: 1", "Cannot find module 'tsx'");
    assert!(!common::is_port_race(&other), "{other}");
    // the error reaches the predicate unwrapped: retry_start hands it over as is. The predicate
    // is a fn pointer, so it records what it saw in statics; the assertions run outside it.
    static CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    static HANDED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let seen = std::sync::Mutex::new(Vec::new());
    let got = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(common::retry_start(
            2,
            |e| {
                CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                HANDED.lock().unwrap().push(e.to_owned());
                true
            },
            |attempt| {
                seen.lock().unwrap().push(attempt);
                let r = race.clone();
                async move { if attempt == 0 { Err(r) } else { Ok(7) } }
            },
        ));
    assert_eq!(got, 7);
    assert_eq!(*seen.lock().unwrap(), [0, 1]);
    assert_eq!(CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(*HANDED.lock().unwrap(), std::slice::from_ref(&race));
}

#[tokio::test]
async fn start_once_returns_the_spawn_error_unchanged() {
    let err = common::exited_early_error("exit status: 1", "listen EADDRINUSE");
    // the injected spawn is a fn pointer, so the error is rebuilt by the same production builder
    let got = common::Relay::start_once("http://127.0.0.1:1", None, |_| {
        Box::pin(async {
            Err(common::exited_early_error(
                "exit status: 1",
                "listen EADDRINUSE",
            ))
        })
    })
    .await;
    let returned = got.err();
    assert_eq!(returned, Some(err));
    assert!(common::is_port_race(
        &returned.expect("start_once returned an error")
    ));
}

#[test]
fn only_a_lost_port_race_is_retryable() {
    for race in [
        "relay exited early (exit status: 1); log tail:\nError: listen EADDRINUSE: address already in use 127.0.0.1:4000",
        "relay exited early (exit status: 1); log tail:\nlisten eaddrinuse 127.0.0.1:1",
        "relay exited early (exit status: 1); log tail:\nbind: Address already in use",
    ] {
        assert!(common::is_port_race(race), "{race}");
    }
    for other in [
        "relay not ready in 120 s; log tail:\n",
        // a readiness timeout is not a lost race, whatever its log happens to contain
        "relay not ready in 120 s; log tail:\nlisten EADDRINUSE: address already in use",
        // the phrase without an early exit (bare text) is not enough either
        "Error: listen EADDRINUSE: address already in use 127.0.0.1:4000",
        "bind: Address already in use",
        "relay exited early (exit status: 1); log tail:\nCannot find module 'tsx'",
        "EACCES: permission denied",
        "",
    ] {
        assert!(!common::is_port_race(other), "{other}");
    }
}

fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: std::collections::HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| m.get(k).cloned()
}

#[test]
fn without_a_target_the_native_relay_is_used() {
    // Other inputs alone never switch modes: the target must be explicit.
    let got = common::External::from_vars(vars(&[
        ("RELAY_IT_ORIGIN", "https://relay.example.invalid"),
        ("RELAY_IT_TOKEN_CMD", "true"),
    ]));
    assert!(matches!(got, Ok(None)), "{got:?}");
}

#[test]
fn an_external_target_must_be_explicit_and_complete() {
    use common::{External, Mode};
    let ok = [
        ("RELAY_IT_TARGET", "remote"),
        ("RELAY_IT_ORIGIN", "https://relay.example.invalid"),
        ("RELAY_IT_TOKEN_CMD", "mint-it"),
    ];
    let e = External::from_vars(vars(&ok)).unwrap().unwrap();
    assert_eq!(e.mode, Mode::Remote);
    assert!(e.restart_cmd.is_none() && e.rotate_cmd.is_none() && e.proxy.is_none());

    for bad_target in ["", "Compose", "remote ", "docker", "1"] {
        let mut v = ok.to_vec();
        v[0].1 = bad_target;
        let err = External::from_vars(vars(&v)).unwrap_err();
        assert!(err.contains("RELAY_IT_TARGET"), "{err}");
    }
    let err = External::from_vars(vars(&ok[..1])).unwrap_err();
    assert!(
        err.contains("RELAY_IT_ORIGIN") && err.contains("RELAY_IT_TOKEN_CMD"),
        "{err}"
    );
    let err = External::from_vars(vars(&[ok[0], ok[1], ("RELAY_IT_TOKEN_CMD", "  ")])).unwrap_err();
    assert!(err.contains("RELAY_IT_TOKEN_CMD"), "{err}");
    // remote is https only; loopback http is a compose-only convenience
    for origin in [
        "http://relay.example.invalid",
        "http://127.0.0.1:8080",
        "https://relay.example.invalid/",
        "ws://x",
    ] {
        let err =
            External::from_vars(vars(&[ok[0], ("RELAY_IT_ORIGIN", origin), ok[2]])).unwrap_err();
        assert!(err.contains("RELAY_IT_ORIGIN"), "{origin}: {err}");
    }
    let c = External::from_vars(vars(&[
        ("RELAY_IT_TARGET", "compose"),
        ("RELAY_IT_ORIGIN", "http://127.0.0.1:18090"),
        ok[2],
    ]))
    .unwrap()
    .unwrap();
    assert_eq!(c.mode, Mode::Compose);
    // the proxy settings come as a pair
    let err = External::from_vars(vars(&[
        ok[0],
        ok[1],
        ok[2],
        ("RELAY_IT_PROXY_BIND", "127.0.0.1:1"),
    ]))
    .unwrap_err();
    assert!(err.contains("RELAY_IT_PROXY"), "{err}");
}

#[tokio::test]
async fn a_token_command_must_print_one_jwt_and_never_echoes_it() {
    use common::run_token_cmd_within as run;
    let limit = Duration::from_secs(5);
    assert_eq!(
        run("echo aa.bb.cc", "h", 1, limit).await.unwrap(),
        "aa.bb.cc"
    );
    // the command sees the host id and ttl
    assert_eq!(
        run("echo $RELAY_IT_HOST_ID.$RELAY_IT_TTL.x", "-h1", 7, limit)
            .await
            .unwrap(),
        "-h1.7.x"
    );
    for bad in ["echo not-a-jwt", "echo a.b", "echo 'a.b.c d'", "true"] {
        let err = run(bad, "h", 1, limit).await.unwrap_err().0;
        assert!(err.contains("exactly one JWT"), "{bad}: {err}");
        assert!(
            !err.contains("not-a-jwt") && !err.contains("a.b.c"),
            "{err}"
        );
    }
    // a failing command: status plus a truncated stderr excerpt; its stdout (the token) is not shown
    let long = "x".repeat(2000);
    let err = run(
        &format!("echo sekret.tok.en; echo {long} >&2; exit 3"),
        "h",
        1,
        limit,
    )
    .await
    .unwrap_err()
    .0;
    assert!(
        err.contains("token command failed") && err.contains('3'),
        "{err}"
    );
    assert!(!err.contains("sekret"), "{err}");
    assert!(
        err.len() < 400,
        "stderr excerpt is bounded: {} bytes",
        err.len()
    );
}

#[tokio::test]
async fn a_hung_operator_command_times_out_and_is_named() {
    let t0 = Instant::now();
    let err =
        common::run_token_cmd_within("echo a.b.c; sleep 30", "h", 1, Duration::from_millis(300))
            .await
            .unwrap_err()
            .0;
    assert!(
        err.contains("token command") && err.contains("timed out"),
        "{err}"
    );
    assert!(!err.contains("a.b.c"), "{err}");
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.json");
    let err = common::refresh_key_file("sleep 30", &path, Duration::from_millis(300))
        .await
        .unwrap_err();
    assert!(
        err.contains("RELAY_IT_KEY_CMD") && err.contains("timed out"),
        "{err}"
    );
    assert!(!path.exists(), "a timed-out key command writes nothing");
}

async fn background_pid(pidfile: &std::path::Path) -> u32 {
    for _ in 0..50 {
        if let Ok(s) = std::fs::read_to_string(pidfile)
            && let Ok(pid) = s.trim().parse()
        {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the command never wrote its background pid");
}

#[tokio::test]
async fn cancelling_an_operator_command_kills_its_whole_process_group() {
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("pid");
    // A grandchild (like the ssh behind a log command) that outlives its `sh` unless the group dies.
    let cmd = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
    // Cancel only once the shell has written the pid (bounded wait, so a slow runner cannot
    // cancel it first), long before the command's own 30 s limit fires.
    let mut run = Box::pin(common::run_cmd("op", &cmd, &[], Duration::from_secs(30)));
    let written = async {
        for _ in 0..50 {
            let text = std::fs::read_to_string(&pidfile).unwrap_or_default();
            if text.trim().parse::<u32>().is_ok() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    };
    tokio::select! {
        _ = &mut run => panic!("the command ended before it was cancelled"),
        written = written => assert!(written, "the command wrote its pid"),
    }
    drop(run);
    let pid = background_pid(&pidfile).await;
    let mut gone = false;
    for _ in 0..50 {
        if !common::pid_alive(pid) {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !gone {
        common::kill_group(pid); // do not leak the sleeper when the assertion fails
        let _ = std::process::Command::new("kill")
            .arg(pid.to_string())
            .status();
    }
    assert!(gone, "the grandchild died with the cancelled command");
}

#[tokio::test]
async fn a_command_that_exits_normally_is_not_signalled_afterwards() {
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("pid");
    let cmd = format!(
        "sleep 30 >/dev/null 2>&1 & echo $! > {}; echo done",
        pidfile.display()
    );
    let out = common::run_cmd("op", &cmd, &[], Duration::from_secs(10))
        .await
        .unwrap();
    assert!(out.status.success());
    let pid = background_pid(&pidfile).await;
    // The guard is disarmed after a normal exit: nothing signals the (reusable) group id.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let alive = common::pid_alive(pid);
    let _ = std::process::Command::new("kill")
        .arg(pid.to_string())
        .status();
    assert!(alive, "a finished command's group is left alone");
}

#[tokio::test]
async fn the_key_file_is_refreshed_privately_and_never_from_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.json");
    let limit = Duration::from_secs(5);
    common::refresh_key_file("echo '{\"k\":1}'", &path, limit)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), "{\"k\":1}");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // empty output and a failing command are refused and leave the previous copy alone
    for cmd in ["true", "echo '  '", "echo boom >&2; exit 2"] {
        let err = common::refresh_key_file(cmd, &path, limit)
            .await
            .unwrap_err();
        assert!(err.contains("RELAY_IT_KEY_CMD"), "{cmd}: {err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), "{\"k\":1}");
    }
    let err = common::refresh_key_file("true", &path, limit)
        .await
        .unwrap_err();
    assert!(err.contains("empty key file"), "{err}");
}

#[tokio::test]
async fn the_shutdown_log_line_is_matched_per_host() {
    // sha256("abc") starts with ba7816bf8f01cfea
    assert_eq!(common::host_log_digest("abc").await, "ba7816bf8f01");
    let line = |d: &str, tail: &str| {
        format!("[orca-relay] control closed host={d} gen=1 state=active ageMs=5 {tail}")
    };
    let ok = "code=1000 reason=\"host shutdown\"";
    let mine = line("ba7816bf8f01", ok);
    assert!(common::shutdown_logged(&mine, "ba7816bf8f01"));
    assert!(common::shutdown_logged(
        &format!("noise\n{mine}\n"),
        "ba7816bf8f01"
    ));
    // another host's close, a different code, a different reason, a digest prefix: none count
    assert!(!common::shutdown_logged(
        &line("aaaaaaaaaaaa", ok),
        "ba7816bf8f01"
    ));
    assert!(!common::shutdown_logged(
        &line("ba7816bf8f01", "code=1006 reason=\"x\""),
        "ba7816bf8f01"
    ));
    assert!(!common::shutdown_logged(
        &line("ba7816bf8f01", "code=1000 reason=\"bye\""),
        "ba7816bf8f01"
    ));
    assert!(!common::shutdown_logged(&mine, "ba7816bf8f0"));
}

#[test]
fn the_rotated_kid_is_read_from_the_issuer_cli_line() {
    assert_eq!(
        common::parse_rotated_kid("rotated kid=abc-123_X active_from=1700000000\n"),
        Some("abc-123_X".to_owned())
    );
    assert_eq!(common::parse_rotated_kid("generated kid=abc"), None);
    assert_eq!(common::parse_rotated_kid("rotated kid="), None);
}

#[tokio::test]
async fn a_non_port_error_fails_the_start_at_once() {
    let tried = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let t = std::sync::Arc::clone(&tried);
    let r = tokio::spawn(common::retry_start(5, common::is_port_race, move |_| {
        t.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async { Err::<(), _>("Cannot find module 'tsx'".to_owned()) }
    }))
    .await;
    assert!(r.unwrap_err().is_panic());
    assert_eq!(
        tried.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "no retry"
    );
}

#[tokio::test]
async fn relay_start_retries_a_lost_port_race_with_a_new_port() {
    let mut tried = Vec::new();
    let got = common::retry_start(5, common::is_port_race, |attempt| {
        tried.push(attempt);
        async move {
            if attempt < 2 {
                Err(format!(
                    "relay exited early (exit status: 1); log tail:\nEADDRINUSE on attempt {attempt}"
                ))
            } else {
                Ok(attempt)
            }
        }
    })
    .await;
    assert_eq!(got, 2);
    assert_eq!(tried, [0, 1, 2]);

    let r = tokio::spawn(common::retry_start(
        2,
        common::is_port_race,
        |a| async move {
            Err::<(), _>(format!(
                "relay exited early (exit status: 1); log tail:\nEADDRINUSE still busy {a}"
            ))
        },
    ))
    .await;
    assert!(
        r.unwrap_err().is_panic(),
        "gives up loudly after the budget"
    );
}

#[tokio::test]
async fn killing_the_process_group_reaches_grandchildren() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut cmd = tokio::process::Command::new("sh");
    cmd.args(["-c", "sleep 300 & echo $!; wait"])
        .stdout(std::process::Stdio::piped());
    let mut child = common::spawn_grouped(cmd).expect("spawn");
    let pid = child.id().expect("pid");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .await
        .unwrap();
    let grandchild: u32 = line.trim().parse().expect("grandchild pid");
    assert!(common::pid_alive(grandchild));
    common::kill_group(pid);
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    let mut gone = false;
    for _ in 0..50 {
        if !common::pid_alive(grandchild) {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !gone {
        // do not leak the sleeper when the assertion below fails
        let _ = std::process::Command::new("kill")
            .arg(grandchild.to_string())
            .status();
    }
    assert!(gone, "the grandchild died with its group");
}
