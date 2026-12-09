//! T38a: the serve core over real E2EE v2 handshakes on an in-memory channel (no relay).
#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use gentle_remote_e2ee::{
    Direction, Hello, HostKeys, Kind, Opener, Ready, Sealer, StaticHostKey, Zeroizing,
    derive_session_keys,
};
use gentle_remote_host::serve::{ADMISSION_TIMEOUT, IDLE_TIMEOUT, Serve, WRITE_TIMEOUT};
use gentle_remote_host::sessions::{NoSessions, SessionSource};
use gentle_remote_host_signer::{Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter, load};
use gentle_remote_relay::HostIdentity;
use gentle_remote_shell_client::{SessionState, SessionSummary};
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use std::{
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use tokio::sync::Notify;
use tokio::{io::DuplexStream, task::JoinHandle, time::timeout};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Error as WsError, Message, protocol::Role},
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
        Self::with_sessions(Arc::new(NoSessions))
    }

    fn with_sessions(sessions: Arc<dyn SessionSource>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        let signer = SoftwareSigner::generate();
        RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
        let host = Arc::new(HostIdentity::generate());
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = events.clone();
        let serve = Serve::open_with(path.clone(), host.clone(), sessions, move |event| {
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
    dial_via(env, |ws| ws).await
}

/// `dial` with the host's end of the connection wrapped by `wrap`.
async fn dial_via<S>(env: &Env, wrap: impl FnOnce(Ws) -> S) -> Conn
where
    S: Stream<Item = Result<Message, WsError>> + Sink<Message> + Unpin + Send + 'static,
{
    let (a, b) = tokio::io::duplex(1 << 20);
    let (mut phone, mut host_side) = (
        WebSocketStream::from_raw_socket(a, Role::Client, None).await,
        WebSocketStream::from_raw_socket(b, Role::Server, None).await,
    );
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
    let host_side = wrap(host_side);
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
    async fn send_request(&mut self, request: Value) {
        let frame = self
            .seal
            .seal(Kind::Binary, request.to_string().as_bytes())
            .unwrap();
        self.ws.send(Message::binary(frame)).await.unwrap();
    }

    async fn call(&mut self, request: Value) -> Value {
        self.send_request(request).await;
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

    /// Send the proof without waiting for the reply.
    async fn send_proof(&mut self, key: &SigningKey) {
        let proof = connection_keys::proof(key, &self.hash);
        let spki = connection_keys::public_key(key);
        let body = json!({"proof":{
            "spki_der": STANDARD.encode(spki.as_bytes()), "proof_der": STANDARD.encode(proof)}});
        let frame = self.seal.seal(Kind::Binary, body.to_string().as_bytes());
        self.ws.send(Message::binary(frame.unwrap())).await.unwrap();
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
        json!({"result":{"versions":["serve-provisional-1"],"features":["session.list"],"head":head}})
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
        conn.call(json!({"method":"session.subscribe"})).await,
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

/// A session source with fixed answers that counts its calls and can be held open.
struct Fixed {
    sessions: Vec<SessionSummary>,
    calls: AtomicUsize,
    entered: Notify,
    release: Option<Arc<Notify>>,
}

impl Fixed {
    fn new(sessions: Vec<SessionSummary>) -> Arc<Self> {
        Arc::new(Self {
            sessions,
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            release: None,
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl SessionSource for Fixed {
    fn list(&self) -> Pin<Box<dyn std::future::Future<Output = Vec<SessionSummary>> + Send + '_>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            if let Some(release) = &self.release {
                release.notified().await;
            }
            self.sessions.clone()
        })
    }
}

fn session(id: &str, state: SessionState, last: Option<u64>, pending: u32) -> SessionSummary {
    SessionSummary {
        id: id.into(),
        title_or_folder: None,
        cwd_display: None,
        state,
        last_activity_ms: last,
        pending_approvals: pending,
    }
}

fn dto(id: &str, state: &str, last: Value, pending: u32) -> Value {
    json!({"id":id,"title_or_folder":null,"cwd_display":null,"state":state,
           "last_activity_ms":last,"pending_approvals":pending})
}

#[tokio::test]
async fn an_activated_device_lists_every_session_sorted_and_without_transcript() {
    let source = Fixed::new(vec![
        session("idle-old", SessionState::Idle, Some(1), 0),
        session("working", SessionState::Working, Some(5), 0),
        session("idle-new", SessionState::Idle, Some(9), 0),
        session("asks", SessionState::WaitingApproval, Some(2), 1),
    ]);
    let env = Env::with_sessions(source.clone());
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let listed = conn.call(json!({"method":"session.list"})).await;
    assert_eq!(
        listed,
        json!({"result":{"sessions":[
            dto("asks", "waiting_approval", json!(2), 1),
            dto("working", "working", json!(5), 0),
            dto("idle-new", "idle", json!(9), 0),
            dto("idle-old", "idle", json!(1), 0),
        ]}})
    );
    // Empty params are fine; anything else is invalid and does not touch the sessions.
    let again = conn
        .call(json!({"method":"session.list","params":{}}))
        .await;
    assert_eq!(again, listed);
    assert_eq!(source.calls(), 2);
    for params in [json!({"all":true}), json!([1]), json!("x")] {
        let reply = conn
            .call(json!({"method":"session.list","params":params}))
            .await;
        assert_eq!(reply, json!({"error":"invalid"}));
    }
    assert_eq!(source.calls(), 2);
    // The reply names no transcript, command or path field.
    let text = listed.to_string();
    for field in ["transcript", "message", "prompt", "command", "output"] {
        assert!(!text.contains(field), "{field}");
    }
}

#[tokio::test]
async fn session_list_before_admission_is_refused_and_reads_nothing() {
    let source = Fixed::new(vec![session("s", SessionState::Idle, None, 0)]);
    let env = Env::with_sessions(source.clone());
    let (paired, unknown) = (Phone::new(1), Phone::new(2));
    paired.pair(&env);
    // As the first frame it is not a proof.
    let mut conn = dial(&env).await;
    let reply = conn.call(json!({"method":"session.list"})).await;
    assert_eq!(reply.to_string(), UNAUTHORIZED);
    conn.closed().await;
    // A device that is not in the registry never gets as far as a method.
    let mut conn = dial(&env).await;
    assert_eq!(
        conn.prove(&unknown.key, None).await.to_string(),
        UNAUTHORIZED
    );
    conn.closed().await;
    assert_eq!(source.calls(), 0);
}

#[tokio::test]
async fn a_device_removed_while_the_list_is_read_gets_no_reply() {
    let release = Arc::new(Notify::new());
    let source = Arc::new(Fixed {
        sessions: vec![session("s", SessionState::Idle, None, 0)],
        calls: AtomicUsize::new(0),
        entered: Notify::new(),
        release: Some(release.clone()),
    });
    let env = Env::with_sessions(source.clone());
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    conn.send_request(json!({"method":"session.list"})).await;
    timeout(Duration::from_secs(5), source.entered.notified())
        .await
        .expect("the list was requested");
    env.apply(Change::Revoke(phone.approval.clone()));
    env.serve.poll_registry();
    release.notify_one();
    conn.closed().await;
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

#[tokio::test]
async fn a_same_length_replacement_with_the_same_mtime_is_still_noticed() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let modified = std::fs::metadata(&env.path).unwrap().modified().unwrap();
    let mut bytes = std::fs::read(&env.path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&env.path, &bytes).unwrap();
    let file = std::fs::File::options()
        .write(true)
        .open(&env.path)
        .unwrap();
    file.set_modified(modified).unwrap();
    assert_eq!(
        std::fs::metadata(&env.path).unwrap().modified().unwrap(),
        modified
    );
    env.serve.poll_registry();
    conn.closed().await;
    assert!(
        env.lines()
            .contains(&"Registry reload failed; all phones refused".to_owned())
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_transient_load_failure_is_retried_and_reported_once() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let mode = std::fs::metadata(&env.path).unwrap().permissions();
    std::fs::set_permissions(&env.path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&env.path).is_ok() {
        return; // running as a user that ignores file modes
    }
    env.serve.poll_registry();
    env.serve.poll_registry();
    conn.closed().await;
    // The file never changes from here on; only the transient failure goes away.
    std::fs::set_permissions(&env.path, mode).unwrap();
    env.serve.poll_registry();
    env.serve.poll_registry();
    let again = admitted(&env, &phone).await;
    drop(again);
    let notes: Vec<_> = env
        .lines()
        .into_iter()
        .filter(|l| l.starts_with("Registry"))
        .collect();
    assert_eq!(
        notes,
        [
            "Registry reload failed; all phones refused",
            "Registry reload recovered"
        ]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_fifo_in_place_of_the_registry_fails_the_reload_without_blocking() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    std::fs::remove_file(&env.path).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&env.path)
            .status()
            .unwrap()
            .success()
    );
    let (done, finished) = std::sync::mpsc::channel();
    let serve = env.serve.clone();
    let poll = std::thread::spawn(move || {
        serve.poll_registry();
        let _ = done.send(());
    });
    if finished.recv_timeout(Duration::from_secs(5)).is_err() {
        // Release the blocked open so the test fails instead of hanging.
        drop(std::fs::OpenOptions::new().write(true).open(&env.path));
        poll.join().unwrap();
        panic!("poll_registry blocked on a FIFO");
    }
    poll.join().unwrap();
    conn.closed().await;
    assert!(
        env.lines()
            .contains(&"Registry reload failed; all phones refused".to_owned())
    );
}

#[tokio::test]
async fn a_reconnecting_device_evicts_its_older_connection() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut older = admitted(&env, &phone).await;
    let mut newer = admitted(&env, &phone).await;
    older.closed().await;
    assert_eq!(
        newer.call(json!({"method":"host.info"})).await["result"]["head"]["counter"],
        2
    );
    // The replaced connection is reported as such, never as a refusal or a plain disconnect.
    let mut lines = env.lines();
    lines.sort();
    let (connected, replaced) = (
        format!("Phone connected: {}", phone.prefix()),
        format!("Phone replaced by a newer connection: {}", phone.prefix()),
    );
    assert_eq!(lines, [connected.clone(), connected, replaced]);
}

#[tokio::test(start_paused = true)]
async fn the_admission_deadline_is_ten_seconds_from_the_hello() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut in_time = dial(&env).await;
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert_eq!(
        in_time.prove(&phone.key, None).await,
        json!({"result":{"status":"authenticated"}})
    );
    let mut late = dial(&env).await;
    tokio::time::sleep(Duration::from_secs(11)).await;
    late.closed().await;
    assert_eq!(env.lines()[1], "Phone refused: handshake timed out");
}

/// Holds the host's second write-readiness (the `authenticated` reply) until released.
#[derive(Default)]
struct Hold {
    reached: Notify,
    released: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

struct Held {
    inner: Ws,
    ready: usize,
    /// Stall once this many write-readinesses have completed.
    stall: usize,
    hold: Arc<Hold>,
}

impl Stream for Held {
    type Item = Result<Message, WsError>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

impl Sink<Message> for Held {
    type Error = WsError;
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), WsError>> {
        if self.ready == self.stall && !self.hold.released.load(Ordering::SeqCst) {
            *self.hold.waker.lock().unwrap() = Some(cx.waker().clone());
            self.hold.reached.notify_one();
            return Poll::Pending;
        }
        let ready = Pin::new(&mut self.inner).poll_ready(cx);
        self.ready += usize::from(ready.is_ready());
        ready
    }
    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), WsError> {
        Pin::new(&mut self.inner).start_send(item)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), WsError>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), WsError>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[tokio::test]
async fn a_device_revoked_before_the_authenticated_reply_is_told_nothing() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let hold = Arc::new(Hold::default());
    let held = hold.clone();
    let mut conn = dial_via(&env, move |inner| Held {
        inner,
        ready: 0,
        stall: 1,
        hold: held,
    })
    .await;
    conn.send_proof(&phone.key).await;
    // The host has admitted the device and is about to write `authenticated`.
    hold.reached.notified().await;
    env.apply(Change::Revoke(phone.approval.clone()));
    env.serve.poll_registry();
    hold.released.store(true, Ordering::SeqCst);
    hold.waker.lock().unwrap().take().unwrap().wake();
    conn.closed().await;
    assert_eq!(env.lines(), ["Phone refused: device not authorized"]);
}

/// An admitted phone whose socket never becomes writable once it asks `host.info`: the
/// host's reply is stuck, and nothing but cancellation or the write deadline can end it.
async fn stuck_reply(env: &Env, phone: &Phone) -> Conn {
    let hold = Arc::new(Hold::default());
    let held = hold.clone();
    let mut conn = dial_via(env, move |inner| Held {
        inner,
        ready: 0,
        stall: 2,
        hold: held,
    })
    .await;
    let reply = conn.prove(&phone.key, None).await;
    assert_eq!(reply, json!({"result":{"status":"authenticated"}}));
    conn.send_request(json!({"method":"host.info"})).await;
    hold.reached.notified().await;
    conn
}

fn all_slots_are_free(env: &Env) -> bool {
    let slots: Vec<_> = (0..4).filter_map(|_| env.serve.try_slot()).collect();
    slots.len() == 4
}

#[tokio::test(start_paused = true)]
async fn revocation_ends_a_connection_stuck_in_a_reply_and_frees_its_slot() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = stuck_reply(&env, &phone).await;
    env.apply(Change::Revoke(phone.approval.clone()));
    env.serve.poll_registry();
    conn.closed().await;
    assert!(all_slots_are_free(&env));
}

#[tokio::test(start_paused = true)]
async fn a_newer_connection_ends_one_stuck_in_a_reply() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut stuck = stuck_reply(&env, &phone).await;
    let _newer = admitted(&env, &phone).await;
    stuck.closed().await;
    assert!(env.lines().contains(&format!(
        "Phone replaced by a newer connection: {}",
        phone.prefix()
    )));
}

#[tokio::test(start_paused = true)]
async fn a_reply_that_cannot_be_written_ends_at_the_write_deadline() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = stuck_reply(&env, &phone).await;
    tokio::time::sleep(WRITE_TIMEOUT + Duration::from_secs(1)).await;
    conn.closed().await;
    assert!(
        env.lines()
            .contains(&"Phone connection closed: write timed out".to_owned())
    );
    assert!(all_slots_are_free(&env));
}

#[tokio::test(start_paused = true)]
async fn a_phone_that_never_proves_is_dropped_at_the_admission_deadline() {
    let env = Env::new();
    let mut conn = dial(&env).await;
    tokio::time::sleep(ADMISSION_TIMEOUT + Duration::from_secs(1)).await;
    conn.closed().await;
    assert_eq!(env.lines(), ["Phone refused: handshake timed out"]);
    assert!(env.serve.try_slot().is_some());
}

#[tokio::test(start_paused = true)]
async fn an_admitted_phone_that_goes_quiet_is_closed_at_the_idle_deadline() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    tokio::time::sleep(IDLE_TIMEOUT + Duration::from_secs(1)).await;
    conn.closed().await;
    assert_eq!(
        env.lines(),
        [
            format!("Phone connected: {}", phone.prefix()),
            format!("Phone disconnected: {}", phone.prefix())
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_bad_first_frame_is_a_handshake_refusal() {
    let env = Env::new();
    let (_phone, host_side) = tokio::io::duplex(1 << 10);
    let host_side = WebSocketStream::from_raw_socket(host_side, Role::Server, None).await;
    let slot = env.serve.try_slot().unwrap();
    env.serve
        .serve_connection(slot, Message::text("not a hello"), host_side)
        .await;
    assert_eq!(env.lines(), ["Phone refused: secure handshake rejected"]);
}
