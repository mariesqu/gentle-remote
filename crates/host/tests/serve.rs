//! T38a: the serve core over real E2EE v2 handshakes on an in-memory channel (no relay).
#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use gentle_remote_e2ee::{
    Direction, Hello, HostKeys, Kind, Opener, Ready, Sealer, StaticHostKey, Zeroizing,
    derive_session_keys,
};
use gentle_remote_host::serve::Serve;
use gentle_remote_host_signer::{Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter, load};
use gentle_remote_relay::HostIdentity;
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use tokio::{io::DuplexStream, task::JoinHandle, time::timeout};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::Role},
};

const UNAUTHORIZED: &str = r#"{"error":"unauthorized"}"#;

struct Env {
    _dir: tempfile::TempDir,
    path: PathBuf,
    signer: SoftwareSigner,
    host: Arc<HostIdentity>,
    events: Arc<Mutex<Vec<String>>>,
    serve: Arc<Serve>,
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

    fn pair(&self, env: &Env) {
        let device = Device::new(
            TrustedDevice {
                device_key: connection_keys::public_key(&self.key),
                approval_key: self.approval.clone(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new("phone").unwrap(),
                attestation_verified: true,
            },
            vec![],
        )
        .unwrap();
        env.apply(Change::Pair(device));
    }

    fn prefix(&self) -> String {
        self.approval.fingerprint().to_string()[..19].to_owned()
    }
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        let signer = SoftwareSigner::generate();
        RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
        let host = Arc::new(HostIdentity::generate());
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = events.clone();
        let serve = Serve::open(path.clone(), host.clone(), move |event| {
            log.lock().unwrap().push(event.line());
        })
        .unwrap();
        Self {
            _dir: dir,
            path,
            signer,
            host,
            events,
            serve,
        }
    }

    fn apply(&self, change: Change) {
        RegistryWriter::open(&self.path, &self.signer)
            .unwrap()
            .apply(change)
            .unwrap();
    }

    fn lines(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

type Ws = WebSocketStream<DuplexStream>;

struct Conn {
    ws: Ws,
    seal: Sealer,
    open: Opener,
    hash: [u8; 32],
    task: JoinHandle<()>,
}

/// Dial the serve core with a real E2EE v2 hello and stop after the ready frame.
async fn dial(env: &Env) -> Conn {
    let (a, b) = tokio::io::duplex(1 << 20);
    let (mut phone, host_side) = (
        WebSocketStream::from_raw_socket(a, Role::Client, None).await,
        WebSocketStream::from_raw_socket(b, Role::Server, None).await,
    );
    let mut host_side = host_side;
    let slot = env.serve.try_slot().expect("free slot");
    let mobile = StaticHostKey::from_secret(Zeroizing::new([11; 32]));
    let host_pk = *env.host.public_key();
    let hello = json!({
        "type":"e2ee_hello", "v":2, "clientPublicKeyB64":STANDARD.encode(mobile.public_key()),
        "clientNonceB64":STANDARD.encode([22; 32]),
        "capabilities":{"framing":[2],"payloadKinds":["text","binary"]},
        "context":{"protocol":"orca-mobile-e2ee","initiator":"mobile","responder":"desktop",
                   "transport":"relay","relayHostId":env.host.relay_host_id()}
    })
    .to_string();
    phone.send(Message::text(hello.clone())).await.unwrap();
    let first = host_side.next().await.unwrap().unwrap();
    let serve = env.serve.clone();
    let task = tokio::spawn(async move { serve.serve_connection(slot, first, host_side).await });
    let ready = Ready::parse(&phone.next().await.unwrap().unwrap().into_data()).unwrap();
    let hello = Hello::parse(hello.as_bytes()).unwrap();
    ready.check_against(&hello, &host_pk).unwrap();
    let (keys, hash) = derive_session_keys(&mobile.shared_key(&host_pk).unwrap(), &hello, &ready);
    Conn {
        ws: phone,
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
        task,
    }
}

impl Conn {
    async fn call(&mut self, request: Value) -> Value {
        let frame = self
            .seal
            .seal(Kind::Binary, request.to_string().as_bytes())
            .unwrap();
        self.ws.send(Message::binary(frame)).await.unwrap();
        let reply = self.ws.next().await.unwrap().unwrap().into_data();
        serde_json::from_slice(&self.open.open(Kind::Binary, &reply).unwrap()).unwrap()
    }

    async fn prove(&mut self, key: &SigningKey, transcript: Option<[u8; 32]>) -> Value {
        let proof = connection_keys::proof(key, &transcript.unwrap_or(self.hash));
        let spki = connection_keys::public_key(key);
        self.call(json!({"proof":{
            "spki_der": STANDARD.encode(spki.as_bytes()), "proof_der": STANDARD.encode(proof)}}))
            .await
    }

    /// The next frame must be a close (or the end of the stream), never application data.
    async fn closed(&mut self) {
        let next = timeout(Duration::from_secs(5), self.ws.next())
            .await
            .unwrap();
        assert!(!matches!(next, Some(Ok(m)) if m.is_binary() || m.is_text()));
        timeout(Duration::from_secs(5), &mut self.task)
            .await
            .expect("connection task ends")
            .unwrap();
    }
}

async fn admitted(env: &Env, phone: &Phone) -> Conn {
    let mut conn = dial(env).await;
    let reply = conn.prove(&phone.key, None).await;
    assert_eq!(reply, json!({"result":{"status":"authenticated"}}));
    conn
}

#[tokio::test]
async fn an_activated_device_gets_host_info_with_the_registry_head() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let loaded = load(&env.path).unwrap();
    let mut conn = admitted(&env, &phone).await;
    let head = json!({"counter":loaded.head.counter(),"digest":hex::encode(loaded.head.digest())});
    let info = conn.call(json!({"method":"host.info"})).await;
    assert_eq!(
        info,
        json!({"result":{"versions":["serve-provisional-1"],"features":[],"head":head}})
    );
    let info = conn
        .call(json!({"method":"host.info","params":{"include_head":true}}))
        .await;
    let record = STANDARD.encode(loaded.records.last().unwrap().encode());
    assert_eq!(info["result"]["head"], head);
    assert_eq!(info["result"]["head_record"], record);
    for params in [
        json!({"since_counter":1}),
        json!({"include_pinned":true}),
        json!({"include_head":"yes"}),
    ] {
        let reply = conn
            .call(json!({"method":"host.info","params":params}))
            .await;
        assert_eq!(reply, json!({"error":"invalid"}));
    }
    // Any other method is refused, and the connection stays usable.
    assert_eq!(
        conn.call(json!({"method":"session.list"})).await,
        json!({"error":"unauthorized"})
    );
    assert_eq!(
        conn.call(json!({"method":"host.info"})).await["result"]["head"],
        head
    );
    assert_eq!(
        env.lines(),
        [format!("Phone connected: {}", phone.prefix())]
    );
    drop(conn.ws);
    timeout(Duration::from_secs(5), conn.task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        env.lines()[1],
        format!("Phone disconnected: {}", phone.prefix())
    );
}

#[tokio::test]
async fn bad_proof_unknown_pending_and_revoked_share_one_refusal() {
    let env = Env::new();
    let (paired, revoked, unknown) = (Phone::new(1), Phone::new(2), Phone::new(3));
    paired.pair(&env);
    revoked.pair(&env);
    env.apply(Change::Revoke(revoked.approval.clone()));
    env.serve.poll_registry();
    // A pending device is not in the registry, so it is the same case as an unknown key.
    for (phone, transcript) in [(&paired, Some([9; 32])), (&unknown, None), (&revoked, None)] {
        let mut conn = dial(&env).await;
        let reply = conn.prove(&phone.key, transcript).await;
        assert_eq!(reply.to_string(), UNAUTHORIZED);
        conn.closed().await;
    }
    // A malformed proof frame is refused the same way to the phone, with its own category.
    let mut conn = dial(&env).await;
    assert_eq!(
        conn.call(json!({"proof":"x"})).await.to_string(),
        UNAUTHORIZED
    );
    conn.closed().await;
    let denied = "Phone refused: device not authorized";
    assert_eq!(
        env.lines(),
        [
            denied,
            denied,
            denied,
            "Phone refused: proof frame malformed"
        ]
    );
}

#[tokio::test]
async fn the_connection_count_is_bounded() {
    let env = Env::new();
    let slots: Vec<_> = (0..4).map(|_| env.serve.try_slot().unwrap()).collect();
    assert!(env.serve.try_slot().is_none());
    assert_eq!(env.lines(), ["Phone refused: host busy"]);
    drop(slots);
    assert!(env.serve.try_slot().is_some());
}

#[tokio::test]
async fn removing_a_device_closes_only_its_live_connection() {
    let env = Env::new();
    let (gone, kept) = (Phone::new(1), Phone::new(2));
    gone.pair(&env);
    kept.pair(&env);
    let mut a = admitted(&env, &gone).await;
    let mut b = admitted(&env, &kept).await;
    env.apply(Change::Revoke(gone.approval.clone()));
    env.serve.poll_registry();
    // After the reload returned, no reply may reach the removed phone.
    let frame = a
        .seal
        .seal(Kind::Binary, br#"{"method":"host.info"}"#)
        .unwrap();
    let _ = a.ws.send(Message::binary(frame)).await;
    a.closed().await;
    assert_eq!(
        b.call(json!({"method":"host.info"})).await["result"]["head"]["counter"],
        4
    );
    let lines = env.lines();
    assert!(lines.contains(&format!("Phone disconnected: {}", gone.prefix())));
    assert!(!lines.contains(&format!("Phone disconnected: {}", kept.prefix())));
}

#[tokio::test]
async fn a_failed_reload_denies_everyone_and_closes_every_connection() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    std::fs::write(&env.path, b"not a registry").unwrap();
    env.serve.poll_registry();
    conn.closed().await;
    assert!(
        env.lines()
            .contains(&"Registry reload failed; all phones refused".to_owned())
    );
    let mut again = dial(&env).await;
    assert_eq!(
        again.prove(&phone.key, None).await.to_string(),
        UNAUTHORIZED
    );
    again.closed().await;
}

#[tokio::test]
async fn a_change_is_noticed_at_admission_without_the_timer() {
    let env = Env::new();
    let phone = Phone::new(1);
    let mut conn = dial(&env).await;
    phone.pair(&env);
    // The registry changed after the last reload; admission reloads first.
    assert_eq!(
        conn.prove(&phone.key, None).await,
        json!({"result":{"status":"authenticated"}})
    );
}
