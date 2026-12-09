// T38b: `serve` against the real pinned relay. Same fixture as pinned.rs.
#![cfg(unix)]
macro_rules! env {
    ("CARGO_MANIFEST_DIR") => {
        std::env::var("GENTLE_REMOTE_RELAY_FIXTURE_CRATE")
            .unwrap_or_else(|_| std::env!("CARGO_MANIFEST_DIR").into())
    };
}

#[path = "../../relay-it/tests/common/mod.rs"]
mod common;

#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;
#[path = "support/feeds.rs"]
mod feeds;

use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use common::{Fixture, within};
use futures_util::{SinkExt, StreamExt};
use gentle_remote_e2ee::{
    Direction, Hello, HostKeys, Kind, Opener, Ready, Sealer, StaticHostKey, Zeroizing,
    derive_session_keys,
};
use gentle_remote_host::{
    pair_transport,
    relay_devices::{self, RelayDevices},
    revoke,
    serve::Serve,
    serve_run::{self, FileTokens, RelayLink},
    sessions::NoSessions,
    subscribe::{NoFeeds, SessionFeeds},
};
use gentle_remote_host_signer::{Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter};
use gentle_remote_relay::{BackoffConfig, ControlConfig, TokenProvider, TransportPolicy};
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};
use tokio_util::sync::CancellationToken;

type PhoneSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

fn control_config() -> ControlConfig {
    ControlConfig {
        refresh_min_interval: Duration::from_secs(1),
        transport: TransportPolicy {
            allow_insecure_loopback: true,
            ..TransportPolicy::default()
        },
        ..ControlConfig::default()
    }
}

struct Phone {
    key: SigningKey,
    approval: ApprovalKey,
}

impl Phone {
    fn new(seed: u8) -> Self {
        Self {
            key: connection_keys::signing_key(seed),
            approval: ApprovalKey::from_sec1(&SoftwareSigner::generate().public_key()).unwrap(),
        }
    }

    fn prefix(&self) -> String {
        self.approval.fingerprint().to_string()[..19].to_owned()
    }
}

/// A live relay, a registry with one paired phone, and `run` serving it.
struct Stage {
    fx: Fixture,
    _dir: tempfile::TempDir,
    registry: PathBuf,
    signer: SoftwareSigner,
    resume: String,
    status: Arc<Mutex<Vec<String>>>,
    events: Arc<Mutex<Vec<String>>>,
    cancel: CancellationToken,
    task: std::thread::JoinHandle<()>,
}

/// Install a resume credential over the control socket through the same typed call `pair` uses
/// at activation (T45). Returns the resume token the phone presents and its relay device ID.
async fn install_resume(fx: &Fixture) -> (String, String) {
    let cfg = control_config();
    let (mut session, _offer, device) = within(
        30,
        "control",
        pair_transport::begin(&fx.relay.origin, &fx.identity, fx.provider(600), &cfg),
    )
    .await
    .unwrap();
    let token = URL_SAFE_NO_PAD.encode([5u8; 32]);
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
    within(
        15,
        "install",
        session.install_resume_credential(&device, &hash, Duration::from_secs(10)),
    )
    .await
    .unwrap();
    session.shutdown().await;
    (token, device)
}

/// Dial the relay as a phone and present `credential`; no relay hello is read yet.
async fn dial(fx: &Fixture, credential: &str) -> PhoneSocket {
    let (mut phone, _) = within(
        15,
        "phone dial",
        connect_async(format!(
            "ws://127.0.0.1:{}/v1/connect/{}",
            fx.relay.port,
            fx.identity.relay_host_id()
        )),
    )
    .await
    .unwrap();
    phone
        .send(Message::text(
            json!({"type":"relay-auth","v":1,"mode":"connect","credential":credential}).to_string(),
        ))
        .await
        .unwrap();
    phone
}

impl Stage {
    async fn start(phone: &Phone) -> Option<Self> {
        Self::start_with(phone, false).await
    }

    /// `removed`: the phone is already out of the registry when `serve` starts, but its relay
    /// device is still recorded beside it (as after a `revoke` while `serve` was not running).
    async fn start_with(phone: &Phone, removed: bool) -> Option<Self> {
        Self::start_full(phone, removed, Arc::new(NoFeeds)).await
    }

    /// `start`, with `serve` following the sessions of `feeds`.
    async fn start_feeds(phone: &Phone, feeds: Arc<dyn SessionFeeds>) -> Option<Self> {
        Self::start_full(phone, false, feeds).await
    }

    async fn start_full(
        phone: &Phone,
        removed: bool,
        feeds: Arc<dyn SessionFeeds>,
    ) -> Option<Self> {
        if let Some(why) = common::missing_prerequisite() {
            assert!(
                common::skip_allowed(
                    std::env::var("RELAY_IT_ALLOW_SKIP").ok().as_deref(),
                    std::env::var("RELAY_IT_REQUIRE").ok().as_deref(),
                ),
                "relay integration prerequisites missing: {why}"
            );
            eprintln!("SKIPPED relay integration test (RELAY_IT_ALLOW_SKIP): {why}");
            return None;
        }
        let fx = Fixture::start().await;
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("registry");
        let signer = SoftwareSigner::generate();
        RegistryWriter::create(&registry, &signer, DeviceList::default()).unwrap();
        let device = Device::new(
            TrustedDevice {
                device_key: connection_keys::public_key(&phone.key),
                approval_key: phone.approval.clone(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new("phone").unwrap(),
                attestation_verified: true,
            },
            vec![],
        )
        .unwrap();
        RegistryWriter::open(&registry, &signer)
            .unwrap()
            .apply(Change::Pair(device))
            .unwrap();
        let (resume, relay_device) = install_resume(&fx).await;
        // `pair` records this at activation.
        RelayDevices::new(relay_devices::beside(&registry))
            .insert(&phone.approval.fingerprint().to_string(), &relay_device)
            .unwrap();
        if removed {
            RegistryWriter::open(&registry, &signer)
                .unwrap()
                .apply(Change::Revoke(phone.approval.clone()))
                .unwrap();
        }

        let token_file = dir.path().join("token");
        let minted = fx.provider(600).token().await.unwrap();
        std::fs::write(&token_file, minted).unwrap();
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tokens = Arc::new(FileTokens::open(&token_file).unwrap());

        let events = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(Mutex::new(Vec::new()));
        let serve = Serve::open_full(
            registry.clone(),
            fx.identity.clone(),
            Arc::new(NoSessions),
            feeds,
            {
                let events = events.clone();
                move |event| events.lock().unwrap().push(event.line())
            },
        )
        .unwrap();
        let cancel = CancellationToken::new();
        // The loop's future is not `Send` (the control session is not `Sync`), so it runs on a
        // thread of its own, as it does under the CLI's current-thread runtime.
        let task = std::thread::spawn({
            let (host, origin, cancel) =
                (fx.identity.clone(), fx.relay.origin.clone(), cancel.clone());
            let status = status.clone();
            move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(serve_run::run(
                        serve,
                        host,
                        RelayLink {
                            director: origin,
                            control: control_config(),
                            backoff: BackoffConfig {
                                base: Duration::from_millis(200),
                                cap: Duration::from_secs(2),
                                max_attempts: 8,
                            },
                        },
                        tokens,
                        move |line: &str| status.lock().unwrap().push(line.to_owned()),
                        cancel,
                    ));
            }
        });
        let stage = Self {
            fx,
            _dir: dir,
            registry,
            signer,
            resume,
            status,
            events,
            cancel,
            task,
        };
        stage.wait_status("Relay connected", 1).await;
        Some(stage)
    }

    fn count(list: &Mutex<Vec<String>>, line: &str) -> usize {
        list.lock().unwrap().iter().filter(|l| *l == line).count()
    }

    async fn wait_status(&self, line: &str, count: usize) {
        within(90, line, async {
            while Self::count(&self.status, line) < count {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    }

    async fn wait_event(&self, line: &str) {
        within(15, line, async {
            while Self::count(&self.events, line) == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    }

    /// Dial as the paired phone's relay device and complete the E2EE v2 handshake.
    async fn connect(&self) -> Conn {
        let mut ws = dial(&self.fx, &self.resume).await;
        let hello = within(15, "relay hello", ws.next()).await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(hello.to_text().unwrap()).unwrap()["ok"],
            true
        );
        let mobile = StaticHostKey::from_secret(Zeroizing::new([11; 32]));
        let host_pk = *self.fx.identity.public_key();
        let hello = json!({
            "type":"e2ee_hello", "v":2, "clientPublicKeyB64":STANDARD.encode(mobile.public_key()),
            "clientNonceB64":STANDARD.encode([22; 32]),
            "capabilities":{"framing":[2],"payloadKinds":["text","binary"]},
            "context":{"protocol":"orca-mobile-e2ee","initiator":"mobile","responder":"desktop",
                       "transport":"relay","relayHostId":self.fx.identity.relay_host_id()}
        })
        .to_string();
        ws.send(Message::text(hello.clone())).await.unwrap();
        let ready = within(15, "ready", ws.next()).await.unwrap().unwrap();
        let ready = Ready::parse(&ready.into_data()).unwrap();
        let hello = Hello::parse(hello.as_bytes()).unwrap();
        ready.check_against(&hello, &host_pk).unwrap();
        let (keys, hash) =
            derive_session_keys(&mobile.shared_key(&host_pk).unwrap(), &hello, &ready);
        Conn {
            ws,
            seal: Sealer::new(
                keys.mobile_to_desktop(),
                keys.session_id(),
                Direction::MobileToDesktop,
            ),
            open: Opener::new(
                keys.desktop_to_mobile(),
                keys.session_id(),
                Direction::DesktopToMobile,
            ),
            hash,
        }
    }

    async fn stop(self) {
        self.cancel.cancel();
        let task = self.task;
        within(
            15,
            "serve stops",
            tokio::task::spawn_blocking(move || task.join()),
        )
        .await
        .unwrap()
        .unwrap();
    }
}

struct Conn {
    ws: PhoneSocket,
    seal: Sealer,
    open: Opener,
    hash: [u8; 32],
}

impl Conn {
    async fn call(&mut self, request: Value) -> Value {
        let frame = self
            .seal
            .seal(Kind::Binary, request.to_string().as_bytes())
            .unwrap();
        self.ws.send(Message::binary(frame)).await.unwrap();
        self.next_frame().await
    }

    /// The next sealed frame from the host, reply or pushed event.
    async fn next_frame(&mut self) -> Value {
        let reply = within(15, "frame", self.ws.next()).await.unwrap().unwrap();
        serde_json::from_slice(&self.open.open(Kind::Binary, &reply.into_data()).unwrap()).unwrap()
    }

    async fn prove(&mut self, key: &SigningKey) -> Value {
        let proof = connection_keys::proof(key, &self.hash);
        let spki = connection_keys::public_key(key);
        self.call(json!({"proof":{
            "spki_der":STANDARD.encode(spki.as_bytes()),"proof_der":STANDARD.encode(proof)}}))
            .await
    }

    /// The relay closes the data leg once the host drops it.
    async fn closed(&mut self) {
        within(15, "connection closed", async {
            loop {
                match self.ws.next().await {
                    None | Some(Err(_) | Ok(Message::Close(_))) => return,
                    Some(Ok(_)) => {}
                }
            }
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build; see crates/relay-it/README.md"]
async fn a_paired_phone_reconnects_through_the_relay_and_gets_host_info() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start(&phone).await else {
        return;
    };
    let mut conn = stage.connect().await;
    assert_eq!(
        conn.prove(&phone.key).await,
        json!({"result":{"status":"authenticated"}})
    );
    let info = conn
        .call(json!({"method":"host.info","params":{"include_head":true}}))
        .await;
    let head = &info["result"]["head"];
    assert_eq!(head["counter"], 2, "{info}");
    assert_eq!(head["digest"].as_str().unwrap().len(), 64);
    assert!(info["result"]["head_record"].is_string());
    assert_eq!(
        info["result"]["features"],
        json!(["session.list", "session.subscribe"])
    );
    // The stage serves no sessions, so the list is empty (the sources are tested in-memory).
    assert_eq!(
        conn.call(json!({"method":"session.list"})).await,
        json!({"result":{"sessions":[]}})
    );
    assert_eq!(
        conn.call(json!({"method":"session.history"})).await,
        json!({"error":"unauthorized"})
    );
    assert_eq!(
        stage.events.lock().unwrap().clone(),
        [format!("Phone connected: {}", phone.prefix())]
    );
    drop(conn);
    stage.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn a_paired_phone_follows_a_session_through_the_relay_and_unsubscribing_closes_its_feed() {
    let phone = Phone::new(1);
    let feeds = feeds::FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let Some(stage) = Stage::start_feeds(&phone, feeds).await else {
        return;
    };
    let mut conn = stage.connect().await;
    assert_eq!(
        conn.prove(&phone.key).await,
        json!({"result":{"status":"authenticated"}})
    );
    let subscribe = json!({"method":"session.subscribe","params":{"session_id":"s1"}});
    assert_eq!(
        conn.call(subscribe).await,
        json!({"result":{"subscribed":true,"epoch":"e1","revision":3}})
    );
    assert_eq!(
        conn.next_frame().await,
        json!({"event":"session.resync","session_id":"s1","epoch":"e1","revision":3,
               "snapshot":{"working":true,"question_open":false}})
    );
    s1.event(4);
    assert_eq!(
        conn.next_frame().await,
        json!({"event":"session.event","session_id":"s1","epoch":"e1","revision":4,
               "payload":{"kind":"message","data":{"n":4}}})
    );
    let unsubscribe = json!({"method":"session.unsubscribe","params":{"session_id":"s1"}});
    assert_eq!(
        conn.call(unsubscribe).await,
        json!({"result":{"unsubscribed":true}})
    );
    within(15, "the feed is closed", async {
        while s1.live() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    drop(conn);
    stage.stop().await;
}

const RENEWED: &str = "Phone reconnect credential renewed";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn the_relay_renews_the_resume_credential_only_for_an_authenticated_connection() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start(&phone).await else {
        return;
    };
    // A refused proof is never confirmed to the relay.
    let mut refused = stage.connect().await;
    assert_eq!(
        refused.prove(&connection_keys::signing_key(9)).await,
        json!({"error":"unauthorized"})
    );
    refused.closed().await;
    stage
        .wait_event("Phone refused: device not authorized")
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(Stage::count(&stage.status, RENEWED), 0);
    // An authenticated one is: the relay answers `device-resume-confirmed` with `renewed`.
    let mut conn = stage.connect().await;
    assert_eq!(
        conn.prove(&phone.key).await,
        json!({"result":{"status":"authenticated"}})
    );
    stage.wait_status(RENEWED, 1).await;
    // The renewal is not a gate: the connection keeps working, and no failure was said.
    assert_eq!(
        conn.call(json!({"method":"host.info"})).await["result"]["versions"],
        json!(["serve-provisional-1"])
    );
    assert!(
        !stage
            .status
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("not renewed"))
    );
    drop(conn);
    stage.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn an_unknown_device_is_refused() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start(&phone).await else {
        return;
    };
    let mut conn = stage.connect().await;
    assert_eq!(
        conn.prove(&connection_keys::signing_key(9)).await,
        json!({"error":"unauthorized"})
    );
    conn.closed().await;
    stage
        .wait_event("Phone refused: device not authorized")
        .await;
    stage.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn revoking_a_device_closes_its_live_connection() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start(&phone).await else {
        return;
    };
    let mut conn = stage.connect().await;
    assert_eq!(
        conn.prove(&phone.key).await,
        json!({"result":{"status":"authenticated"}})
    );
    RegistryWriter::open(&stage.registry, &stage.signer)
        .unwrap()
        .apply(Change::Revoke(phone.approval.clone()))
        .unwrap();
    // The poll timer notices the change; nothing else triggers a reload.
    conn.closed().await;
    stage
        .wait_event(&format!("Phone disconnected: {}", phone.prefix()))
        .await;
    stage.stop().await;
}

const REVOKED: &str = "Relay credential revoked for a removed phone";

/// The relay refuses `credential`: a refusal hello, or a close without one.
async fn assert_refused(fx: &Fixture, credential: &str) {
    let mut ws = dial(fx, credential).await;
    loop {
        match within(15, "refusal", ws.next()).await {
            Some(Ok(Message::Text(text))) => {
                let hello: Value = serde_json::from_str(text.as_str()).unwrap();
                assert_eq!(hello["ok"], false, "{hello}");
                return;
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            None | Some(Err(_) | Ok(Message::Close(_))) => return,
            Some(Ok(other)) => panic!("unexpected frame {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn a_removed_phones_relay_credential_is_revoked_after_the_reload() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start(&phone).await else {
        return;
    };
    let sidecar = RelayDevices::new(relay_devices::beside(&stage.registry));
    assert_eq!(sidecar.load().unwrap().len(), 1);
    // Still paired: no revoke is sent, and the credential reaches the host.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(Stage::count(&stage.status, REVOKED), 0);
    drop(stage.connect().await);
    RegistryWriter::open(&stage.registry, &stage.signer)
        .unwrap()
        .apply(Change::Revoke(phone.approval.clone()))
        .unwrap();
    stage.wait_status(REVOKED, 1).await;
    assert_refused(&stage.fx, &stage.resume).await;
    assert!(sidecar.load().unwrap().is_empty());
    stage.stop().await;
}

/// The `revoke` command's own selection and commit path, with the stage's software signer in
/// place of the passphrase prompt.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn the_revoke_command_closes_the_live_connection_and_the_relay_refuses_the_resume_dial() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start(&phone).await else {
        return;
    };
    let mut conn = stage.connect().await;
    assert_eq!(
        conn.prove(&phone.key).await,
        json!({"result":{"status":"authenticated"}})
    );
    let (phones, head) = revoke::phones(&stage.registry).unwrap();
    let selected =
        revoke::select(&phones, &phone.approval.fingerprint().to_string()[..14]).unwrap();
    revoke::commit(&stage.registry, &stage.signer, selected, head, || true).unwrap();
    conn.closed().await;
    stage
        .wait_event(&format!("Phone disconnected: {}", phone.prefix()))
        .await;
    stage.wait_status(REVOKED, 1).await;
    assert_refused(&stage.fx, &stage.resume).await;
    assert!(
        RelayDevices::new(relay_devices::beside(&stage.registry))
            .load()
            .unwrap()
            .is_empty()
    );
    stage.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn serve_revokes_the_credential_of_a_phone_removed_while_it_was_not_running() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start_with(&phone, true).await else {
        return;
    };
    stage.wait_status(REVOKED, 1).await;
    assert_refused(&stage.fx, &stage.resume).await;
    let sidecar = RelayDevices::new(relay_devices::beside(&stage.registry));
    assert!(sidecar.load().unwrap().is_empty());
    stage.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn serve_reconnects_after_the_relay_control_drops() {
    let phone = Phone::new(1);
    let Some(mut stage) = Stage::start(&phone).await else {
        return;
    };
    stage.fx.relay.restart().await;
    stage
        .wait_status("Relay connection lost; reconnecting", 1)
        .await;
    stage.wait_status("Relay connected", 2).await;
    // The restarted relay keeps the resume credential, so the phone gets through again.
    let mut conn = stage.connect().await;
    assert_eq!(
        conn.prove(&phone.key).await,
        json!({"result":{"status":"authenticated"}})
    );
    drop(conn);
    stage.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn a_silent_connection_does_not_delay_another_phone() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start(&phone).await else {
        return;
    };
    // A peer that is admitted by the relay and then says nothing holds its attach for the whole
    // attach budget; the second phone must not wait for it.
    let silent = dial(&stage.fx, &stage.resume).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = std::time::Instant::now();
    let mut conn = stage.connect().await;
    assert_eq!(
        conn.prove(&phone.key).await,
        json!({"result":{"status":"authenticated"}})
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    // The silent one is dropped at the end of its attach, and the operator is told once.
    stage
        .wait_status("Attach failed; connection dropped", 1)
        .await;
    drop((silent, conn));
    stage.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn a_full_host_says_so_once_before_attaching() {
    let phone = Phone::new(1);
    let Some(stage) = Stage::start(&phone).await else {
        return;
    };
    // Four connections that finished the handshake and sent no proof hold every slot.
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(stage.connect().await);
    }
    let (first, second) = (
        dial(&stage.fx, &stage.resume).await,
        dial(&stage.fx, &stage.resume).await,
    );
    stage
        .wait_status("Host full; connection refused before attach", 1)
        .await;
    stage.wait_event("Phone refused: host busy").await;
    // One announcement per streak, though two connections were refused.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        Stage::count(&stage.status, "Host full; connection refused before attach"),
        1
    );
    drop((first, second, held));
    stage.stop().await;
}
