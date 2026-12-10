//! T38a: the serve core over real E2EE v2 handshakes on an in-memory channel (no relay).
#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;
#[path = "support/feeds.rs"]
mod feeds;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use feeds::{FakeFeeds, FakeSession};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use gentle_remote_e2ee::{
    Direction, Hello, HostKeys, Kind, Opener, Ready, Sealer, StaticHostKey, Zeroizing,
    derive_session_keys,
};
use gentle_remote_host::approvals::{Approvals, BridgeApprovals, Problem, Verdict};
use gentle_remote_host::requests::{
    BridgePrompts, Failure, Pending, Prompts, Sent, SessionView, View,
};
use gentle_remote_host::serve::{
    ADMISSION_TIMEOUT, IDLE_TIMEOUT, KEEPALIVE_INTERVAL, MAX_HOST_INFO_RECORDS, Serve,
    WRITE_TIMEOUT,
};
use gentle_remote_host::sessions::{BridgeSessions, Listing, NoSessions, SessionSource};
use gentle_remote_host::subscribe::{MAX_EVENT_BYTES, NoFeeds, SessionFeeds, Since, Step};
use gentle_remote_host_signer::{Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_phone_pin::{Checked, Head as PinHead, Pin as PhonePin, Reply};
use gentle_remote_registry::{RECORD_LEN, Record, SigningDomain};
use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter, load};
use gentle_remote_relay::HostIdentity;
use gentle_remote_shell_client::{DirStatus, Limits, SessionState, SessionSummary};
use p256::ecdsa::{SigningKey, VerifyingKey};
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
        Self::build(sessions, Arc::new(NoFeeds))
    }

    fn with_feeds(feeds: Arc<dyn SessionFeeds>) -> Self {
        Self::build(Arc::new(NoSessions), feeds)
    }

    fn build(sessions: Arc<dyn SessionSource>, feeds: Arc<dyn SessionFeeds>) -> Self {
        Self::build_with(sessions, feeds, None, None)
    }

    fn with_prompts(prompts: Arc<dyn Prompts>) -> Self {
        Self::build_with(Arc::new(NoSessions), Arc::new(NoFeeds), Some(prompts), None)
    }

    /// A host that takes signed prompts and signed approvals (T41).
    fn with_approvals(approvals: Arc<dyn Approvals>) -> Self {
        Self::build_with(
            Arc::new(NoSessions),
            Arc::new(NoFeeds),
            Some(FakePrompts::new(None)),
            Some(approvals),
        )
    }

    fn build_with(
        sessions: Arc<dyn SessionSource>,
        feeds: Arc<dyn SessionFeeds>,
        prompts: Option<Arc<dyn Prompts>>,
        approvals: Option<Arc<dyn Approvals>>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        let signer = SoftwareSigner::generate();
        RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
        let host = Arc::new(HostIdentity::generate());
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = events.clone();
        let on_event = move |event: gentle_remote_host::serve::Event| {
            log.lock().unwrap().push(event.line());
        };
        let serve = match prompts {
            Some(prompts) => Serve::open_signed(
                path.clone(),
                host.clone(),
                sessions,
                feeds,
                prompts,
                approvals,
                on_event,
            ),
            None => Serve::open_full(path.clone(), host.clone(), sessions, feeds, on_event),
        }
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
    dial_full(env, wrap, |_: &str| {}).await
}

/// `dial`, with `authenticated` run by the host once the phone is authenticated (T14a).
async fn dial_hooked(env: &Env, authenticated: impl FnOnce(&str) + Send + 'static) -> Conn {
    dial_full(env, |ws| ws, authenticated).await
}

async fn dial_full<S>(
    env: &Env,
    wrap: impl FnOnce(Ws) -> S,
    authenticated: impl FnOnce(&str) + Send + 'static,
) -> Conn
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
    let task = tokio::spawn(async move {
        serve
            .serve_connection_with(slot, first, host_side, authenticated)
            .await
    });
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
        self.next_frame().await
    }

    /// The next sealed frame from the host, reply or pushed event.
    async fn next_frame(&mut self) -> Value {
        let frame = timeout(Duration::from_secs(10), self.ws.next())
            .await
            .expect("a frame in time")
            .unwrap()
            .unwrap()
            .into_data();
        serde_json::from_slice(&self.open.open(Kind::Binary, &frame).unwrap()).unwrap()
    }

    /// No frame arrives within a short time (the connection stays open).
    async fn silent(&mut self) {
        let next = timeout(Duration::from_millis(300), self.ws.next()).await;
        assert!(next.is_err(), "an unexpected frame or close: {next:?}");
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
        json!({"result":{"versions":["serve-provisional-1"],"features":["session.list","session.subscribe"],"head":head}})
    );
    let info = conn
        .call(json!({"method":"host.info","params":{"include_head":true}}))
        .await;
    let record = STANDARD.encode(loaded.records.last().unwrap().encode());
    assert_eq!(info["result"]["head"], head);
    assert_eq!(info["result"]["head_record"], record);
    for params in [json!({"include_head":"yes"}), json!([])] {
        let reply = conn
            .call(json!({"method":"host.info","params":params}))
            .await;
        assert_eq!(reply, json!({"error":"invalid"}));
    }
    // Any other method is refused, and the connection stays usable.
    assert_eq!(
        conn.call(json!({"method":"session.history"})).await,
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
    dir: Mutex<Option<DirStatus>>,
    calls: AtomicUsize,
    entered: Notify,
    release: Option<Arc<Notify>>,
}

impl Fixed {
    fn new(sessions: Vec<SessionSummary>) -> Arc<Self> {
        Arc::new(Self {
            sessions,
            dir: Mutex::new(Some(DirStatus::Ready)),
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            release: None,
        })
    }

    fn set_dir(&self, dir: Option<DirStatus>) {
        *self.dir.lock().unwrap() = dir;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl SessionSource for Fixed {
    fn list(&self) -> Pin<Box<dyn std::future::Future<Output = Listing> + Send + '_>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            if let Some(release) = &self.release {
                release.notified().await;
            }
            Listing {
                sessions: self.sessions.clone(),
                dir: *self.dir.lock().unwrap(),
            }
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
        dir: Mutex::new(Some(DirStatus::Ready)),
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
    // Nothing sealed may arrive before the close: the list read finished after the revocation.
    while let Some(Ok(frame)) = timeout(Duration::from_secs(5), conn.ws.next())
        .await
        .expect("the connection ends")
    {
        assert!(
            !frame.is_binary() && !frame.is_text(),
            "a frame reached a removed device"
        );
    }
    timeout(Duration::from_secs(5), &mut conn.task)
        .await
        .expect("connection task ends")
        .unwrap();
}

#[tokio::test]
async fn the_session_directory_state_is_reported_once_until_it_changes() {
    let source = Fixed::new(vec![]);
    let env = Env::with_sessions(source.clone());
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let list = json!({"method":"session.list"});
    let empty = json!({"result":{"sessions":[]}});
    let unavailable = json!({"result":{"sessions":[],"unavailable":true}});
    // A healthy directory says nothing.
    source.set_dir(Some(DirStatus::Ready));
    assert_eq!(conn.call(list.clone()).await, empty);
    // Missing is an empty list, reported once however often the phone asks.
    source.set_dir(Some(DirStatus::Missing));
    for _ in 0..3 {
        assert_eq!(conn.call(list.clone()).await, empty);
    }
    // Unusable directories say so to the phone, each state reported once.
    for dir in [
        DirStatus::NotPrivate,
        DirStatus::NotPrivate,
        DirStatus::ForeignOwner,
    ] {
        source.set_dir(Some(dir));
        assert_eq!(conn.call(list.clone()).await, unavailable);
    }
    // No agent directory at all: unavailable, and nothing new to report.
    source.set_dir(None);
    assert_eq!(conn.call(list.clone()).await, unavailable);
    source.set_dir(Some(DirStatus::Ready));
    assert_eq!(conn.call(list.clone()).await, empty);
    assert_eq!(
        env.lines()[1..],
        [
            "Session list: session directory not found",
            "Session list unavailable: session directory is not private",
            "Session list unavailable: session directory is owned by another user",
            "Session list available",
        ]
    );
}

/// A fake bridge for one session: the ADR-0018 exchange, then the hello, as the real bridge does.
fn fake_bridge(agent: &std::path::Path, id: &str, working: bool) -> JoinHandle<()> {
    fake_bridge_with(agent, id, working, None)
}

/// `fake_bridge`, which after the hello exchange records the next command and answers it with
/// the given frame, its `id` set to the command's.
fn fake_bridge_with(
    agent: &std::path::Path,
    id: &str,
    working: bool,
    respond: Option<(Arc<Mutex<Vec<Value>>>, Value)>,
) -> JoinHandle<()> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use gentle_remote_shell_client::compute_mac;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let dir = agent.join("remote");
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let sock = dir.join("s-fake.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let secret = [7u8; 32];
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("s-fake.secret"))
        .unwrap();
    std::io::Write::write_all(&mut file, &secret).unwrap();
    let id = id.to_owned();
    let mut respond = respond;
    tokio::spawn(async move {
        // Without a scripted answer the bridge serves any number of connections.
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut read = BufReader::new(read);
            let mut line = String::new();
            read.read_line(&mut line).await.unwrap();
            let init: Value = serde_json::from_str(&line).unwrap();
            let host_nonce = B64.decode(init["nonce"].as_str().unwrap()).unwrap();
            let bridge_nonce = [9u8; 32];
            let mac = compute_mac(
                &secret,
                b"bridge",
                &host_nonce,
                &bridge_nonce,
                "s-fake.sock",
            );
            let hello = |reply_to: Option<&str>| {
                let mut frame = json!({"type":"hello","epoch":"00112233445566aa","rev":1,
                "oldest_rev":1,"sessionId":id,"working":working,"question_open":false});
                if let Some(reply_to) = reply_to {
                    frame["id"] = json!(reply_to);
                }
                format!("{frame}\n")
            };
            let proof = json!({"t":"auth.proof","v":1,"nonce":B64.encode(bridge_nonce),
            "mac":B64.encode(mac)});
            write
                .write_all(format!("{proof}\n").as_bytes())
                .await
                .unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap(); // the host's proof
            write.write_all(hello(None).as_bytes()).await.unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap();
            let command: Value = serde_json::from_str(&line).unwrap();
            let reply = hello(command["id"].as_str());
            write.write_all(reply.as_bytes()).await.unwrap();
            let multi = respond.is_none();
            if let Some((record, mut frame)) = respond.take() {
                // Hangs up at once, without reading the command.
                if frame == json!("close_before") {
                    return;
                }
                line.clear();
                read.read_line(&mut line).await.unwrap();
                let command: Value = serde_json::from_str(&line).unwrap();
                // A null frame is a bridge that took the command and never answers.
                let silent = frame.is_null();
                // Reads the command, then hangs up without an answer.
                let hang_up = frame == json!("close");
                if hang_up {
                    record.lock().unwrap().push(command);
                    return;
                }
                frame["id"] = command["id"].clone();
                record.lock().unwrap().push(command);
                if !silent {
                    write
                        .write_all(format!("{frame}\n").as_bytes())
                        .await
                        .unwrap();
                }
            }
            if multi {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    drop((read, write));
                });
                continue;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            break;
        }
    })
}

#[tokio::test]
async fn a_bridge_socket_under_the_agent_directory_shows_up_through_the_real_source() {
    // Short, so the socket path fits sun_path.
    let agent = tempfile::Builder::new()
        .prefix("gh")
        .tempdir_in("/tmp")
        .unwrap();
    let bridge = fake_bridge(agent.path(), "live-1", true);
    let source = Arc::new(BridgeSessions::new(agent.path().to_owned()));
    let env = Env::with_sessions(source);
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let listed = conn.call(json!({"method":"session.list"})).await;
    assert_eq!(
        listed,
        json!({"result":{"sessions":[dto("live-1", "working", Value::Null, 0)]}})
    );
    drop(bridge);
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

/// How often the host ran its post-authentication hook.
type Seen = Arc<Mutex<Vec<String>>>;

/// The hook records the approval-key fingerprint it was told.
fn bump(seen: &Seen) -> impl FnOnce(&str) + Send + 'static {
    let seen = seen.clone();
    move |fingerprint| seen.lock().unwrap().push(fingerprint.to_owned())
}

async fn ran(seen: &Seen, times: usize) {
    timeout(Duration::from_secs(5), async {
        while seen.lock().unwrap().len() < times {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the hook ran");
}

#[tokio::test]
async fn the_post_authentication_hook_runs_once_and_only_after_the_proof_is_accepted() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let count = Seen::default();
    let mut conn = dial_hooked(&env, bump(&count)).await;
    // The handshake alone, with no proof yet, is not authentication.
    conn.silent().await;
    assert!(count.lock().unwrap().is_empty());
    let reply = conn.prove(&phone.key, None).await;
    assert_eq!(reply, json!({"result":{"status":"authenticated"}}));
    ran(&count, 1).await;
    // Serving requests never runs it again.
    for _ in 0..3 {
        conn.call(json!({"method":"host.info"})).await;
    }
    drop(conn.ws);
    timeout(Duration::from_secs(5), conn.task)
        .await
        .unwrap()
        .unwrap();
    // It is told the full fingerprint the sidecar of relay devices is keyed by.
    assert_eq!(
        *count.lock().unwrap(),
        [phone.approval.fingerprint().to_string()]
    );
}

#[tokio::test]
async fn the_hook_fingerprint_finds_the_entry_pair_wrote_to_the_relay_device_sidecar() {
    use gentle_remote_host::relay_devices::{self, RelayDevices};
    use gentle_remote_registration::provisional::RegistrationReply;
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    // `pair` records the relay device under the key of the pending registration's reply.
    let reply = RegistrationReply::Pending {
        fingerprint: phone.approval.fingerprint(),
    };
    let RegistrationReply::Pending { fingerprint } = &reply else {
        unreachable!()
    };
    let devices = RelayDevices::new(relay_devices::beside(&env.path));
    devices
        .insert(&relay_devices::sidecar_key(fingerprint), "dev-a")
        .unwrap();
    let seen = Seen::default();
    let mut conn = dial_hooked(&env, bump(&seen)).await;
    conn.prove(&phone.key, None).await;
    ran(&seen, 1).await;
    // What `serve` is told on authentication, looked up in what the real reader loads.
    let key = seen.lock().unwrap()[0].clone();
    assert_eq!(
        devices.load().unwrap().get(&key).map(String::as_str),
        Some("dev-a")
    );
    // And the registry's own view of the phone uses the same key (the reload revokes by it).
    assert_eq!(env.serve.registered().unwrap(), [key].into());
}

#[tokio::test]
async fn the_post_authentication_hook_never_runs_for_a_refused_connection() {
    let env = Env::new();
    let (paired, unknown) = (Phone::new(1), Phone::new(2));
    paired.pair(&env);
    let count = Seen::default();
    // A wrong transcript, an unknown device and a malformed proof frame are refused alike.
    let mut conn = dial_hooked(&env, bump(&count)).await;
    assert_eq!(
        conn.prove(&paired.key, Some([9; 32])).await.to_string(),
        UNAUTHORIZED
    );
    conn.closed().await;
    let mut conn = dial_hooked(&env, bump(&count)).await;
    assert_eq!(
        conn.prove(&unknown.key, None).await.to_string(),
        UNAUTHORIZED
    );
    conn.closed().await;
    let mut conn = dial_hooked(&env, bump(&count)).await;
    assert_eq!(
        conn.call(json!({"proof":"x"})).await.to_string(),
        UNAUTHORIZED
    );
    conn.closed().await;
    assert!(count.lock().unwrap().is_empty());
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

/// The canonical base64 records of a `host.info` field, decoded.
fn wire_records(field: &Value) -> Vec<Record> {
    field
        .as_array()
        .expect("an array of records")
        .iter()
        .map(|r| Record::decode(&STANDARD.decode(r.as_str().unwrap()).unwrap()).unwrap())
        .collect()
}

fn info(params: Value) -> Value {
    json!({"method":"host.info","params":params})
}

/// Append `n` more signed records (allowlist changes of `phone`) through the writer.
fn grow(env: &Env, phone: &Phone, n: usize) {
    let mut writer = RegistryWriter::open(&env.path, &env.signer).unwrap();
    for i in 0..n {
        writer
            .apply(Change::SetAllowlist {
                key: phone.approval.clone(),
                allowlist: vec![["a", "b"][i % 2].to_owned()],
            })
            .unwrap();
    }
}

/// Registry file layout, from `registry-writer`'s `store.rs` (`encode_file`): 4 magic bytes and
/// 1 version byte, a u32 big-endian record count, `RECORD_LEN` bytes per record, then the device
/// list. `store.rs` keeps these constants private; `load` below rejects a file that drifts.
const COUNT_AT: usize = 5;
const HEADER_LEN: usize = 9;

/// Rewrite the registry file as a chain of `total` records: the current chain, then more
/// records ending in the current head's device list. The writer fsyncs every record, which is
/// too slow for hundreds; the earlier records only chain and sign (their device digests are
/// arbitrary), which is all `load` checks.
fn long_chain(env: &Env, total: u64) {
    let bytes = std::fs::read(&env.path).unwrap();
    let old = load(&env.path).unwrap();
    let tail = &bytes[HEADER_LEN + old.records.len() * RECORD_LEN..];
    let key = VerifyingKey::from_sec1_bytes(&env.signer.public_key()).unwrap();
    let last_devices = old.records.last().unwrap().devices;
    let mut records = old.records.clone();
    for counter in old.records.len() as u64 + 1..=total {
        let mut record = Record {
            counter,
            prev: records.last().map_or([0; 32], Record::digest),
            devices: if counter == total {
                last_devices
            } else {
                [counter as u8; 32]
            },
            key,
            signature: [0; 64],
        };
        let msg = SigningDomain::Production.signed_bytes(&record);
        record.signature = env.signer.sign(&msg).unwrap();
        records.push(record);
    }
    let mut file = bytes[..COUNT_AT].to_vec();
    file.extend_from_slice(&u32::try_from(total).unwrap().to_be_bytes());
    for r in &records {
        file.extend_from_slice(&r.encode());
    }
    file.extend_from_slice(tail);
    std::fs::write(&env.path, file).unwrap();
    assert_eq!(load(&env.path).unwrap().records.len() as u64, total);
}

#[tokio::test]
async fn host_info_returns_the_records_after_since_counter() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    grow(&env, &phone, 2);
    env.serve.poll_registry();
    let all = load(&env.path).unwrap().records;
    assert_eq!(all.len(), 4);
    let mut conn = admitted(&env, &phone).await;
    let b64 = |r: &Record| json!(STANDARD.encode(r.encode()));
    // Exclusive bound: the record at `since_counter` is never in `records`.
    let reply = conn.call(info(json!({"since_counter":1}))).await;
    assert_eq!(
        reply["result"]["records"],
        json!([b64(&all[1]), b64(&all[2]), b64(&all[3])])
    );
    assert!(reply["result"].get("pinned_record").is_none());
    assert!(reply["result"].get("head_record").is_none());
    assert_eq!(reply["result"]["head"]["counter"], 4);
    // The pinned record is the one at `since_counter`, only when asked for.
    let reply = conn
        .call(info(json!({"since_counter":2,"include_pinned":true})))
        .await;
    assert_eq!(reply["result"]["pinned_record"], b64(&all[1]));
    assert_eq!(
        reply["result"]["records"],
        json!([b64(&all[2]), b64(&all[3])])
    );
    let reply = conn
        .call(info(json!({"since_counter":2,"include_pinned":false})))
        .await;
    assert!(reply["result"].get("pinned_record").is_none());
    // `since_counter` at the head: nothing after it, and the pinned record is the head.
    let reply = conn
        .call(info(
            json!({"since_counter":4,"include_pinned":true,"include_head":true}),
        ))
        .await;
    assert_eq!(reply["result"]["records"], json!([]));
    assert_eq!(reply["result"]["pinned_record"], b64(&all[3]));
    assert_eq!(reply["result"]["head_record"], b64(&all[3]));
    // Without `since_counter`, `include_pinned` is ignored: no records, no pinned record.
    let reply = conn.call(info(json!({"include_pinned":true}))).await;
    assert!(reply["result"].get("records").is_none());
    assert!(reply["result"].get("pinned_record").is_none());
    assert_eq!(reply["result"]["head"]["counter"], 4);
}

#[tokio::test]
async fn host_info_refuses_a_bad_since_counter_and_keeps_the_connection() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let bad = [
        // Names no record: zero, above the head.
        json!({"since_counter":0}),
        json!({"since_counter":3}),
        json!({"since_counter":u64::MAX}),
        // Not a counter the wire can carry.
        json!({"since_counter":-1}),
        json!({"since_counter":1.5}),
        json!({"since_counter":9_007_199_254_740_992_u64}),
        json!({"since_counter":"1"}),
        json!({"since_counter":null}),
        json!({"since_counter":true}),
        // Wrong flag types.
        json!({"since_counter":1,"include_pinned":"yes"}),
        json!({"since_counter":1,"include_pinned":1}),
        json!({"include_pinned":null}),
        // An unknown cursor fails the whole call, even with `include_head`.
        json!({"since_counter":3,"include_head":true,"include_pinned":true}),
    ];
    for params in bad {
        let reply = conn.call(info(params.clone())).await;
        assert_eq!(reply, json!({"error":"invalid"}), "{params}");
    }
    let reply = conn.call(info(json!({"since_counter":2}))).await;
    assert_eq!(reply["result"]["records"], json!([]));
}

#[tokio::test]
async fn a_phone_pages_a_long_gap_and_the_pin_check_accepts_the_head() {
    let env = Env::new();
    let phone = Phone::new(1);
    phone.pair(&env);
    // A full page after the pin at 1, then a short one of 44 records.
    let max = MAX_HOST_INFO_RECORDS as u64;
    let total = 1 + max + 44;
    long_chain(&env, total);
    env.serve.poll_registry();
    let all = load(&env.path).unwrap().records;
    assert_eq!(all.len() as u64, total);
    let mut conn = admitted(&env, &phone).await;
    // At most `MAX_HOST_INFO_RECORDS` per response, the first right after `since_counter`.
    let reply = conn.call(info(json!({"since_counter":1}))).await;
    let first = wire_records(&reply["result"]["records"]);
    assert_eq!(first.len() as u64, max);
    assert_eq!(
        (first[0].counter, first[first.len() - 1].counter),
        (2, max + 1)
    );
    assert_eq!(reply["result"]["head"]["counter"], total);
    let reply = conn.call(info(json!({"since_counter":max + 1}))).await;
    let second = wire_records(&reply["result"]["records"]);
    assert_eq!((second[0].counter, second.len()), (max + 2, 44));
    // The phone-pin reference check follows the pages to the head.
    let genesis = &all[0];
    let mut pin = PhonePin::from_pairing(&genesis.encode(), &genesis.digest()).unwrap();
    let mut pages = 0;
    let mut first_page = true;
    let done = loop {
        let params = json!({"since_counter":pin.counter,"include_pinned":first_page});
        let result = conn.call(info(params)).await["result"].clone();
        let head = PinHead {
            counter: result["head"]["counter"].as_u64().unwrap(),
            digest: hex::decode(result["head"]["digest"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        let records = wire_records(&result["records"]);
        let reply = Reply::Page {
            head,
            records: &records,
        };
        let checked = if first_page {
            let pinned = wire_records(&json!([result["pinned_record"]]));
            pin.check_first_page(pinned.first(), reply)
        } else {
            assert!(result.get("pinned_record").is_none());
            pin.check_next_page(reply)
        };
        pages += 1;
        first_page = false;
        match checked.unwrap() {
            Checked::Done(p) => break p,
            Checked::More(p) => pin = p,
        }
    };
    assert_eq!(pages, 2);
    assert_eq!(done.counter, total);
    assert_eq!(done.digest, all[all.len() - 1].digest());
}

#[tokio::test]
async fn host_info_follows_the_registry_after_a_reload() {
    let env = Env::new();
    let (first, second) = (Phone::new(1), Phone::new(2));
    first.pair(&env);
    let mut conn = admitted(&env, &first).await;
    let reply = conn.call(info(json!({"since_counter":1}))).await;
    assert_eq!(reply["result"]["head"]["counter"], 2);
    assert_eq!(wire_records(&reply["result"]["records"]).len(), 1);
    // A change on disk is served only once the host has reloaded and verified it.
    second.pair(&env);
    let reply = conn.call(info(json!({"since_counter":1}))).await;
    assert_eq!(reply["result"]["head"]["counter"], 2);
    assert_eq!(wire_records(&reply["result"]["records"]).len(), 1);
    env.serve.poll_registry();
    let all = load(&env.path).unwrap().records;
    let reply = conn.call(info(json!({"since_counter":1}))).await;
    assert_eq!(reply["result"]["head"]["counter"], 3);
    let records = wire_records(&reply["result"]["records"]);
    assert_eq!(records, all[1..].to_vec());
    assert_eq!(
        reply["result"]["head"]["digest"],
        hex::encode(all[2].digest())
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

fn subscribe(id: &str) -> Value {
    json!({"method":"session.subscribe","params":{"session_id":id}})
}

fn unsubscribe(id: &str) -> Value {
    json!({"method":"session.unsubscribe","params":{"session_id":id}})
}

fn subscribed(epoch: &str, revision: u64) -> Value {
    json!({"result":{"subscribed":true,"epoch":epoch,"revision":revision}})
}

fn snapshot(id: &str, epoch: &str, revision: u64) -> Value {
    json!({"event":"session.resync","session_id":id,"epoch":epoch,"revision":revision,
           "snapshot":{"working":true,"question_open":false}})
}

fn event(id: &str, epoch: &str, revision: u64) -> Value {
    json!({"event":"session.event","session_id":id,"epoch":epoch,"revision":revision,
           "payload":{"kind":"message","data":{"n":revision}}})
}

/// Waits (at most 5 s) until `done` holds.
async fn until(what: &str, done: impl Fn() -> bool) {
    timeout(Duration::from_secs(5), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// A paired, admitted phone on a host that follows `feeds`.
async fn subscriber(feeds: &Arc<FakeFeeds>) -> (Env, Phone, Conn) {
    let env = Env::with_feeds(feeds.clone());
    let phone = Phone::new(1);
    phone.pair(&env);
    let conn = admitted(&env, &phone).await;
    (env, phone, conn)
}

/// Subscribes to `id` (at `epoch`, `revision`) and takes the reply and the snapshot.
async fn watch(conn: &mut Conn, id: &str, epoch: &str, revision: u64) {
    assert_eq!(conn.call(subscribe(id)).await, subscribed(epoch, revision));
    assert_eq!(conn.next_frame().await, snapshot(id, epoch, revision));
}

#[tokio::test]
async fn a_subscription_streams_a_snapshot_then_ordered_events_with_epoch_and_revision() {
    let feeds = FakeFeeds::new();
    let s1: Arc<FakeSession> = feeds.session("s1", "e1", 3);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 3).await;
    s1.event(4);
    s1.event(5);
    assert_eq!(conn.next_frame().await, event("s1", "e1", 4));
    assert_eq!(conn.next_frame().await, event("s1", "e1", 5));
    assert_eq!(s1.opens(), [None]);
}

#[tokio::test]
async fn a_matching_since_replays_without_a_snapshot_and_a_stale_one_gets_a_resync() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let s2 = feeds.session("s2", "e1", 3);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    let since = |id: &str, epoch: &str| {
        json!({"method":"session.subscribe",
               "params":{"session_id":id,"since":{"epoch":epoch,"revision":3}}})
    };
    assert_eq!(conn.call(since("s1", "e1")).await, subscribed("e1", 3));
    conn.silent().await;
    s1.event(4);
    assert_eq!(conn.next_frame().await, event("s1", "e1", 4));
    assert_eq!(
        s1.opens(),
        [Some(Since {
            epoch: "e1".into(),
            revision: 3
        })]
    );
    // Another epoch: the phone must rebuild.
    assert_eq!(conn.call(since("s2", "zz")).await, subscribed("e1", 3));
    assert_eq!(conn.next_frame().await, snapshot("s2", "e1", 3));
    drop(s2);
}

#[tokio::test]
async fn an_epoch_change_gives_a_resync_with_the_new_epoch() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 3).await;
    s1.restart("e2", 0);
    s1.push(Step::Reopen);
    assert_eq!(conn.next_frame().await, snapshot("s1", "e2", 0));
    s1.event(1);
    assert_eq!(conn.next_frame().await, event("s1", "e2", 1));
    // A resync the bridge itself reports is forwarded as it is.
    s1.push(Step::Resync {
        epoch: "e2".into(),
        revision: 9,
        snapshot: json!({"working":false,"question_open":true}),
    });
    assert_eq!(
        conn.next_frame().await,
        json!({"event":"session.resync","session_id":"s1","epoch":"e2","revision":9,
               "snapshot":{"working":false,"question_open":true}})
    );
}

#[tokio::test]
async fn an_unknown_session_is_not_found_and_bad_params_are_invalid_and_open_nothing() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let (env, phone, mut conn) = subscriber(&feeds).await;
    assert_eq!(
        conn.call(subscribe("nope")).await,
        json!({"error":"not_found"})
    );
    for params in [
        json!(null),
        json!({}),
        json!({"session_id":""}),
        json!({"session_id":7}),
        json!({"session_id":"s1","extra":1}),
        json!({"session_id":"s1","since":{"epoch":"e1"}}),
    ] {
        let reply = conn
            .call(json!({"method":"session.subscribe","params":params}))
            .await;
        assert_eq!(reply, json!({"error":"invalid"}), "{params}");
    }
    assert!(s1.opens().is_empty());
    // Before admission it is refused like any other method, and opens nothing.
    let mut early = dial(&env).await;
    assert_eq!(early.call(subscribe("s1")).await.to_string(), UNAUTHORIZED);
    early.closed().await;
    assert!(s1.opens().is_empty());
    drop(phone);
}

#[tokio::test]
async fn a_device_revoked_mid_stream_gets_no_further_frame_and_its_feed_is_closed() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let (env, phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 3).await;
    assert_eq!(s1.live(), 1);
    env.apply(Change::Revoke(phone.approval.clone()));
    env.serve.poll_registry();
    s1.event(4);
    conn.closed().await;
    until("the feed is closed", || s1.live() == 0).await;
}

#[tokio::test]
async fn unsubscribing_closes_the_feed_and_nothing_more_is_pushed() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 3).await;
    assert_eq!(
        conn.call(unsubscribe("s1")).await,
        json!({"result":{"unsubscribed":true}})
    );
    until("the feed is closed", || s1.live() == 0).await;
    s1.event(4);
    // The next frame is the answer to this call, not a stray event.
    let info = conn.call(json!({"method":"host.info"})).await;
    assert!(info["result"]["head"].is_object(), "{info}");
    assert_eq!(
        conn.call(unsubscribe("s1")).await,
        json!({"error":"not_found"})
    );
    assert_eq!(
        conn.call(json!({"method":"session.unsubscribe"})).await,
        json!({"error":"invalid"})
    );
}

#[tokio::test]
async fn a_phone_that_disconnects_closes_its_feeds() {
    let feeds = FakeFeeds::new();
    let (s1, s2) = (feeds.session("s1", "e1", 3), feeds.session("s2", "e1", 7));
    let (env, phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 3).await;
    watch(&mut conn, "s2", "e1", 7).await;
    drop(conn.ws);
    timeout(Duration::from_secs(5), conn.task)
        .await
        .unwrap()
        .unwrap();
    until("both feeds are closed", || s1.live() + s2.live() == 0).await;
    assert_eq!(
        env.lines().last().unwrap(),
        &format!("Phone disconnected: {}", phone.prefix())
    );
}

#[tokio::test]
async fn a_phone_holds_at_most_four_subscriptions() {
    let feeds = FakeFeeds::new();
    let sessions: Vec<_> = (1..=5)
        .map(|n| feeds.session(&format!("s{n}"), "e1", n))
        .collect();
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    for n in 1..=4 {
        watch(&mut conn, &format!("s{n}"), "e1", n).await;
    }
    assert_eq!(conn.call(subscribe("s5")).await, json!({"error":"busy"}));
    assert!(sessions[4].opens().is_empty());
    // Subscribing again to one it already follows replaces it; it is not a fifth.
    watch(&mut conn, "s1", "e1", 1).await;
    until("the replaced feed is closed", || sessions[0].live() == 1).await;
    // Freeing one makes room.
    assert_eq!(
        conn.call(unsubscribe("s2")).await,
        json!({"result":{"unsubscribed":true}})
    );
    watch(&mut conn, "s5", "e1", 5).await;
}

#[tokio::test]
async fn a_phone_that_falls_behind_gets_one_resync_and_the_queue_stays_bounded() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 0);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 0).await;
    // A burst far past the queue, with the phone reading nothing.
    let pad = "x".repeat(8 * 1024);
    for revision in 1..=700 {
        s1.event_with(revision, json!({"pad": pad}));
    }
    let mut revisions = Vec::new();
    let resync = loop {
        let frame = conn.next_frame().await;
        match frame["event"].as_str().unwrap() {
            "session.event" => revisions.push(frame["revision"].as_u64().unwrap()),
            "session.resync" => break frame,
            other => panic!("unexpected {other}"),
        }
    };
    // What arrived before the resync is in order from the start, and not everything arrived:
    // the rest was dropped, not buffered.
    assert!(revisions.iter().zip(1..).all(|(got, want)| *got == want));
    assert!(revisions.len() < 700, "{}", revisions.len());
    assert_eq!(resync["revision"], 700);
    assert_eq!(resync["snapshot"], snapshot("s1", "e1", 700)["snapshot"]);
    // The stream continues from the snapshot, with no second resync.
    s1.event(701);
    assert_eq!(conn.next_frame().await, event("s1", "e1", 701));
    conn.silent().await;
    assert_eq!(s1.opens(), [None, None]);
    assert_eq!(s1.live(), 1);
}

#[tokio::test]
async fn a_bridge_that_closes_gives_session_ended_and_frees_the_slot() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 3).await;
    s1.end();
    assert_eq!(
        conn.next_frame().await,
        json!({"event":"session.ended","session_id":"s1"})
    );
    until("the feed is closed", || s1.live() == 0).await;
    assert_eq!(
        conn.call(unsubscribe("s1")).await,
        json!({"error":"not_found"})
    );
}

#[tokio::test(start_paused = true)]
async fn a_live_phone_with_a_subscription_gets_keepalives_and_the_idle_close_waits_for_none() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let (env, phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 3).await;
    // Two intervals of silence from the bridge: two keepalives, and the phone stays.
    tokio::time::sleep(KEEPALIVE_INTERVAL * 2 + Duration::from_secs(5)).await;
    s1.event(4);
    for _ in 0..2 {
        assert_eq!(conn.next_frame().await, json!({"event":"keepalive"}));
    }
    assert_eq!(conn.next_frame().await, event("s1", "e1", 4));
    // Once nothing is subscribed, the idle deadline applies again.
    assert_eq!(
        conn.call(unsubscribe("s1")).await,
        json!({"result":{"unsubscribed":true}})
    );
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
async fn a_dead_phone_with_a_subscription_is_closed_within_about_seventy_seconds() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let env = Env::with_feeds(feeds.clone());
    let phone = Phone::new(1);
    phone.pair(&env);
    // The host's writes stop completing after the snapshot: a phone that stopped reading.
    let hold = Arc::new(Hold::default());
    let held = hold.clone();
    let mut conn = dial_via(&env, move |inner| Held {
        inner,
        ready: 0,
        stall: 4,
        hold: held,
    })
    .await;
    let reply = conn.prove(&phone.key, None).await;
    assert_eq!(reply, json!({"result":{"status":"authenticated"}}));
    watch(&mut conn, "s1", "e1", 3).await;
    tokio::time::sleep(KEEPALIVE_INTERVAL - Duration::from_secs(1)).await;
    assert!(!conn.task.is_finished(), "closed before the keepalive");
    // The keepalive is written at 60 s and cannot be sent; the write deadline ends it at 70 s.
    tokio::time::sleep(WRITE_TIMEOUT + Duration::from_secs(2)).await;
    conn.closed().await;
    assert!(
        env.lines()
            .contains(&"Phone connection closed: write timed out".to_owned())
    );
    until("the feed is closed", || s1.live() == 0).await;
}

#[tokio::test]
async fn requests_and_pushes_interleave_without_losing_or_misreading_a_frame() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 0);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 0).await;
    // 50 pushes with 10 list requests among them; every frame must open under the E2EE counter.
    for round in 0..10u64 {
        for n in 1..=5 {
            s1.event(round * 5 + n);
        }
        conn.send_request(json!({"method":"session.list"})).await;
        tokio::task::yield_now().await;
    }
    let (mut lists, mut revisions) = (0, Vec::new());
    while lists < 10 || revisions.len() < 50 {
        let frame = conn.next_frame().await;
        if frame["event"] == "session.event" {
            revisions.push(frame["revision"].as_u64().unwrap());
        } else {
            assert_eq!(frame, json!({"result":{"sessions":[]}}));
            lists += 1;
        }
    }
    assert_eq!(revisions, (1..=50).collect::<Vec<u64>>());
    // The stream is still in step afterwards.
    assert!(conn.call(json!({"method":"host.info"})).await["result"].is_object());
}

#[tokio::test]
async fn an_event_over_the_cap_is_marked_truncated_without_payload_and_the_stream_goes_on() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 0);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 0).await;
    s1.event_with(1, json!({"pad": "x".repeat(MAX_EVENT_BYTES)}));
    s1.event(2);
    assert_eq!(
        conn.next_frame().await,
        json!({"event":"session.event","session_id":"s1","epoch":"e1","revision":1,
               "payload":null,"truncated":true})
    );
    assert_eq!(conn.next_frame().await, event("s1", "e1", 2));
    assert_eq!(s1.opens(), [None]);
}

#[tokio::test]
async fn the_byte_budget_forces_a_resync_long_before_the_frame_count_would() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 0);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 0).await;
    // Ten events of about 900 KiB (each under the cap) are 9 MiB; only a few frames, far fewer
    // than the frame bound, fit the budget of one subscription.
    let pad = "x".repeat(900 * 1024);
    for revision in 1..=10 {
        s1.event_with(revision, json!({"pad": pad}));
    }
    let mut delivered = 0;
    let resync = loop {
        let frame = conn.next_frame().await;
        match frame["event"].as_str().unwrap() {
            "session.event" => delivered += 1,
            "session.resync" => break frame,
            other => panic!("unexpected {other}"),
        }
    };
    assert!((1..10).contains(&delivered), "{delivered}");
    assert_eq!(resync["revision"], 10);
    s1.event(11);
    assert_eq!(conn.next_frame().await, event("s1", "e1", 11));
    conn.silent().await;
    assert_eq!(s1.opens(), [None, None]);
}

#[tokio::test]
async fn a_burst_on_one_session_does_not_resync_another() {
    let feeds = FakeFeeds::new();
    let (a, b) = (feeds.session("a", "e1", 0), feeds.session("b", "e1", 0));
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "a", "e1", 0).await;
    watch(&mut conn, "b", "e1", 0).await;
    let pad = "x".repeat(8 * 1024);
    for revision in 1..=700 {
        a.event_with(revision, json!({"pad": pad}));
        if revision % 10 == 0 {
            tokio::task::yield_now().await;
        }
    }
    b.event(1);
    let (mut a_resync, mut b_frames) = (false, Vec::new());
    while !a_resync || b_frames.is_empty() {
        let frame = conn.next_frame().await;
        match (
            frame["session_id"].as_str().unwrap(),
            frame["event"].as_str().unwrap(),
        ) {
            ("a", "session.resync") => a_resync = true,
            ("a", _) => {}
            ("b", _) => b_frames.push(frame),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(b_frames, [event("b", "e1", 1)]);
    // A reopens once per drain of its own share, never per event; B is never touched.
    assert_eq!(b.opens().len(), 1);
    assert!(a.opens().len() <= 4, "{}", a.opens().len());
}

#[tokio::test]
async fn a_slow_phone_and_a_chatty_session_reopen_once_per_drain_not_per_event() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 0);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 0).await;
    // Events of 400 KiB with the phone reading nothing: the share fills and cannot drain.
    let pad = "x".repeat(400 * 1024);
    for revision in 1..=30 {
        s1.event_with(revision, json!({"pad": pad}));
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
    }
    assert!(s1.opens().len() <= 2, "{}", s1.opens().len());
    // The phone reads: one resync, from the latest revision, once the backlog is out.
    let mut resyncs = Vec::new();
    while resyncs.is_empty() {
        let frame = conn.next_frame().await;
        if frame["event"] == "session.resync" {
            resyncs.push(frame["revision"].clone());
        }
    }
    assert_eq!(resyncs, [json!(30)]);
    conn.silent().await;
    assert_eq!(s1.opens().len(), 2);
}

// ---- T39: signed prompts ----

/// The approval key of the shared vectors: private scalar `07` repeated, the key `docs/vectors`
/// signs with.
fn vector_key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

/// A phone whose registered approval key is the vector key, so a test can sign for it.
fn signing_phone(seed: u8) -> Phone {
    let public = vector_key().verifying_key().to_sec1_point(false);
    Phone {
        key: connection_keys::signing_key(seed),
        approval: ApprovalKey::from_sec1(public.as_bytes()).unwrap(),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A `session.prompt` request for `env`'s host key, signed with `key` at the given epoch and
/// revision.
fn signed_prompt(
    env: &Env,
    key: &SigningKey,
    session: &str,
    (epoch, revision): (&str, u64),
    text: &str,
    idem: &str,
) -> Value {
    use gentle_remote_phone_request::{PromptFields, prompt_message};
    use p256::ecdsa::{Signature, signature::Signer};
    use sha2::{Digest, Sha256};
    let fingerprint: [u8; 32] = Sha256::digest(env.host.public_key()).into();
    let expires = now_secs() + 30;
    let message = prompt_message(&PromptFields {
        host_fingerprint: &fingerprint,
        session_id: session,
        epoch,
        revision,
        text,
        expires,
        idem,
    });
    let sig: Signature = key.sign(&message);
    json!({"method":"session.prompt","params":{
        "session_id":session,"epoch":epoch,"revision":revision,"text":text,"idem":idem,
        "expires":expires,"sig":STANDARD.encode(sig.normalize_s().to_der().as_bytes())}})
}

/// A prompt for the fake source's session (`epoch-a`, revision 3).
fn prompt_request(env: &Env, key: &SigningKey, session: &str, text: &str, idem: &str) -> Value {
    signed_prompt(env, key, session, ("epoch-a", 3), text, idem)
}

/// A scripted session source: one live session, every prompt written is recorded.
struct FakePrompts {
    view: Mutex<Option<SessionView>>,
    sent: Mutex<Vec<(String, String)>>,
    views: AtomicUsize,
    entered: Notify,
    release: Option<Arc<Notify>>,
    /// Runs inside `view`, with no await before the answer is returned.
    on_view: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// When set, writes end refused with this class and record nothing.
    refuse: Mutex<Option<Failure>>,
}

impl FakePrompts {
    fn new(release: Option<Arc<Notify>>) -> Arc<Self> {
        Arc::new(Self {
            view: Mutex::new(Some(SessionView {
                epoch: "epoch-a".into(),
                revision: 3,
                working: false,
                question_open: false,
            })),
            sent: Mutex::new(Vec::new()),
            views: AtomicUsize::new(0),
            entered: Notify::new(),
            release,
            on_view: Mutex::new(None),
            refuse: Mutex::new(None),
        })
    }

    fn sent(&self) -> Vec<(String, String)> {
        self.sent.lock().unwrap().clone()
    }
}

impl Prompts for FakePrompts {
    fn view(&self, _session_id: &str) -> Pending<'_, View> {
        Box::pin(async move {
            self.views.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            if let Some(release) = &self.release {
                release.notified().await;
            }
            if let Some(hook) = self.on_view.lock().unwrap().take() {
                hook();
            }
            self.view
                .lock()
                .unwrap()
                .clone()
                .map_or(View::Absent, View::Live)
        })
    }

    fn start(
        &self,
        session_id: &str,
        _action_id: &str,
        text: &str,
        _signed_at: u64,
    ) -> Pending<'static, Sent> {
        if let Some(class) = *self.refuse.lock().unwrap() {
            return Box::pin(std::future::ready(Sent::Refused(class)));
        }
        self.sent
            .lock()
            .unwrap()
            .push((session_id.to_owned(), text.to_owned()));
        Box::pin(std::future::ready(Sent::Written))
    }
}

/// A paired, admitted phone with the vector approval key on a host that takes prompts.
async fn prompter(prompts: &Arc<FakePrompts>) -> (Env, Phone, Conn) {
    let env = Env::with_prompts(prompts.clone());
    let phone = signing_phone(1);
    phone.pair(&env);
    let conn = admitted(&env, &phone).await;
    (env, phone, conn)
}

fn accepted() -> Value {
    json!({"result":{"status":"accepted"}})
}

#[tokio::test]
async fn a_signed_prompt_from_a_paired_phone_is_written_once() {
    let prompts = FakePrompts::new(None);
    let (env, _phone, mut conn) = prompter(&prompts).await;
    let request = prompt_request(
        &env,
        &vector_key(),
        "sess-1",
        "Run the tests, please.",
        "idem-prompt-000001",
    );
    assert_eq!(conn.call(request.clone()).await, accepted());
    assert_eq!(
        prompts.sent(),
        [("sess-1".to_owned(), "Run the tests, please.".to_owned())]
    );
    // The same request again is a retry: no second write, and the connection stays open.
    assert_eq!(
        conn.call(request).await,
        json!({"result":{"status":"replayed"}})
    );
    assert_eq!(prompts.sent().len(), 1);
    let next = prompt_request(
        &env,
        &vector_key(),
        "sess-1",
        "And lint.",
        "idem-prompt-000002",
    );
    assert_eq!(conn.call(next).await, accepted());
    assert_eq!(prompts.sent().len(), 2);
}

#[tokio::test]
async fn a_prompt_signed_with_a_key_that_is_not_the_devices_registered_key_is_refused() {
    let prompts = FakePrompts::new(None);
    let env = Env::with_prompts(prompts.clone());
    // Registered with an unrelated approval key; the signer holds the vector key.
    let phone = Phone::new(2);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let request = prompt_request(
        &env,
        &vector_key(),
        "sess-1",
        "hi there",
        "idem-prompt-000001",
    );
    assert_eq!(conn.call(request).await.to_string(), UNAUTHORIZED);
    assert!(prompts.sent().is_empty());
    assert_eq!(prompts.views.load(Ordering::SeqCst), 0);
    // Still served.
    assert_eq!(
        conn.call(json!({"method":"host.info"})).await["result"]["versions"],
        json!(["serve-provisional-1"])
    );
}

#[tokio::test]
async fn a_malformed_prompt_is_invalid_and_reads_nothing() {
    let prompts = FakePrompts::new(None);
    let (_env, _phone, mut conn) = prompter(&prompts).await;
    for params in [
        json!(null),
        json!({}),
        json!({"session_id":"s"}),
        json!([1]),
    ] {
        assert_eq!(
            conn.call(json!({"method":"session.prompt","params":params}))
                .await,
            json!({"error":"invalid"})
        );
    }
    assert_eq!(prompts.views.load(Ordering::SeqCst), 0);
    assert!(prompts.sent().is_empty());
}

#[tokio::test]
async fn a_prompt_for_a_session_that_is_not_live_is_invalid_and_a_busy_one_is_a_conflict() {
    let prompts = FakePrompts::new(None);
    let (env, _phone, mut conn) = prompter(&prompts).await;
    let request = prompt_request(
        &env,
        &vector_key(),
        "sess-1",
        "hi there",
        "idem-prompt-000001",
    );
    *prompts.view.lock().unwrap() = None;
    assert_eq!(conn.call(request.clone()).await, json!({"error":"invalid"}));
    *prompts.view.lock().unwrap() = Some(SessionView {
        epoch: "epoch-a".into(),
        revision: 3,
        working: true,
        question_open: false,
    });
    assert_eq!(conn.call(request).await, json!({"error":"conflict"}));
    assert!(prompts.sent().is_empty());
}

#[tokio::test]
async fn host_info_lists_the_prompt_method_only_when_the_host_takes_prompts() {
    let (env, phone) = (Env::new(), signing_phone(1));
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let info = conn.call(json!({"method":"host.info"})).await;
    assert_eq!(
        info["result"]["features"],
        json!(["session.list", "session.subscribe"])
    );
    let prompts = FakePrompts::new(None);
    let (_env, _phone, mut conn) = prompter(&prompts).await;
    let info = conn.call(json!({"method":"host.info"})).await;
    assert_eq!(
        info["result"]["features"],
        json!(["session.list", "session.subscribe", "session.prompt"])
    );
}

#[tokio::test]
async fn without_prompt_support_the_method_stays_unauthorized_and_nothing_else_opens() {
    // PRESERVE: a host built without prompts refuses `session.prompt` like any unserved method.
    let env = Env::new();
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let request = prompt_request(
        &env,
        &vector_key(),
        "sess-1",
        "hi there",
        "idem-prompt-000001",
    );
    assert_eq!(conn.call(request).await.to_string(), UNAUTHORIZED);
    // And with prompt support, the other mutating methods are still refused, unsigned or not.
    let prompts = FakePrompts::new(None);
    let (_env, _phone, mut conn) = prompter(&prompts).await;
    for method in ["session.steer", "session.abort", "permission.respond"] {
        let reply = conn
            .call(json!({"method":method,"params":{"session_id":"sess-1"}}))
            .await;
        assert_eq!(reply.to_string(), UNAUTHORIZED, "{method}");
    }
    assert_eq!(prompts.views.load(Ordering::SeqCst), 0);
    assert!(prompts.sent().is_empty());
}

#[tokio::test]
async fn a_device_removed_while_its_prompt_is_checked_gets_no_reply_and_nothing_is_written() {
    let release = Arc::new(Notify::new());
    let prompts = FakePrompts::new(Some(release.clone()));
    let (env, phone, mut conn) = prompter(&prompts).await;
    let request = prompt_request(
        &env,
        &vector_key(),
        "sess-1",
        "hi there",
        "idem-prompt-000001",
    );
    conn.send_request(request).await;
    timeout(Duration::from_secs(5), prompts.entered.notified())
        .await
        .expect("the session was looked at");
    env.apply(Change::Revoke(phone.approval.clone()));
    env.serve.poll_registry();
    release.notify_one();
    while let Some(Ok(frame)) = timeout(Duration::from_secs(5), conn.ws.next())
        .await
        .expect("the connection ends")
    {
        assert!(
            !frame.is_binary() && !frame.is_text(),
            "a frame reached a removed device"
        );
    }
    timeout(Duration::from_secs(5), &mut conn.task)
        .await
        .expect("connection task ends")
        .unwrap();
    assert!(prompts.sent().is_empty());
}

#[tokio::test]
async fn a_device_removed_just_before_the_write_starts_gets_no_reply_and_no_write() {
    // The removal lands while the session is read, with no await between it and the start of
    // the write: only the check that starts the write (under the state lock) can catch it.
    let prompts = FakePrompts::new(None);
    let (env, phone, mut conn) = prompter(&prompts).await;
    env.apply(Change::Revoke(phone.approval.clone()));
    let serve = env.serve.clone();
    *prompts.on_view.lock().unwrap() = Some(Box::new(move || serve.poll_registry()));
    let request = prompt_request(
        &env,
        &vector_key(),
        "sess-1",
        "hi there",
        "idem-prompt-000001",
    );
    conn.send_request(request).await;
    while let Some(Ok(frame)) = timeout(Duration::from_secs(5), conn.ws.next())
        .await
        .expect("the connection ends")
    {
        assert!(
            !frame.is_binary() && !frame.is_text(),
            "a frame reached a removed device"
        );
    }
    timeout(Duration::from_secs(5), &mut conn.task)
        .await
        .expect("connection task ends")
        .unwrap();
    assert_eq!(prompts.views.load(Ordering::SeqCst), 1);
    assert!(
        prompts.sent().is_empty(),
        "a removed device's prompt was written"
    );
}

#[tokio::test]
async fn an_inbox_failure_is_reported_once_per_class_until_a_prompt_is_written() {
    let prompts = FakePrompts::new(None);
    let (env, _phone, mut conn) = prompter(&prompts).await;
    let ask = |n: u32| {
        prompt_request(
            &env,
            &vector_key(),
            "sess-1",
            "hi there",
            &format!("idem-prompt-{n:06}"),
        )
    };
    let notices = || {
        env.lines()
            .into_iter()
            .filter(|l| l.starts_with("Prompt not delivered"))
            .collect::<Vec<_>>()
    };
    *prompts.refuse.lock().unwrap() = Some(Failure::NotLive);
    for n in 0..3 {
        assert_eq!(conn.call(ask(n)).await, json!({"error":"conflict"}));
    }
    assert_eq!(notices(), ["Prompt not delivered: inbox_not_live"]);
    // Another class is its own notice.
    *prompts.refuse.lock().unwrap() = Some(Failure::Unsafe);
    assert_eq!(conn.call(ask(3)).await, json!({"error":"conflict"}));
    assert_eq!(notices().len(), 2);
    assert_eq!(notices()[1], "Prompt not delivered: inbox_unsafe");
    // A delivery ends the streak: the same class is said again.
    *prompts.refuse.lock().unwrap() = None;
    assert_eq!(conn.call(ask(4)).await, accepted());
    *prompts.refuse.lock().unwrap() = Some(Failure::NotLive);
    assert_eq!(conn.call(ask(5)).await, json!({"error":"conflict"}));
    assert_eq!(notices().len(), 3);
    // Nothing but the class is printed: no path, id or text.
    for line in env.lines() {
        assert!(!line.contains("hi there") && !line.contains("sess-1") && !line.contains('/'));
    }
}

/// A bridge socket that takes the connection and never speaks.
fn hung_bridge(agent: &std::path::Path) -> JoinHandle<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let dir = agent.join("remote");
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let sock = dir.join("s-hung.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("s-hung.secret"))
        .unwrap();
    std::io::Write::write_all(&mut file, &[7u8; 32]).unwrap();
    tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    })
}

#[tokio::test]
async fn a_bridge_that_never_answers_is_a_conflict_at_the_deadline_and_the_connection_lives() {
    let agent = tempfile::Builder::new()
        .prefix("gh")
        .tempdir_in("/tmp")
        .unwrap();
    let bridge = hung_bridge(agent.path());
    // Discovery would give up on its own after its limits (1 s per socket, 3 s in all); here it
    // is allowed far longer, so only the explicit deadline of the session read can end it.
    let slow = Limits {
        per_session: Duration::from_secs(30),
        total: Duration::from_secs(30),
        ..Limits::default()
    };
    let prompts = BridgePrompts::new(agent.path().to_owned())
        .with_limits(slow)
        .with_deadline(Duration::from_millis(300));
    let env = Env::with_prompts(Arc::new(prompts));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let request = prompt_request(
        &env,
        &vector_key(),
        "live-1",
        "hi there",
        "idem-prompt-000001",
    );
    let started = std::time::Instant::now();
    assert_eq!(conn.call(request).await, json!({"error":"conflict"}));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        conn.call(json!({"method":"host.info"})).await["result"]["versions"],
        json!(["serve-provisional-1"])
    );
    drop(bridge);
}

/// An agent directory with a live session's private inbox, and its fake bridge. The fake
/// bridge's epoch is `00112233445566aa` and its revision 1.
fn live_agent(prefix: &str, working: bool) -> (tempfile::TempDir, PathBuf, JoinHandle<()>) {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    // Short, so the bridge socket path fits sun_path.
    let agent = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .unwrap();
    let inbox = agent.path().join("desktop/inbox/live-1");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&inbox)
        .unwrap();
    for dir in [
        agent.path().join("desktop"),
        agent.path().join("desktop/inbox"),
    ] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(inbox.join(".owner"), "1").unwrap();
    let bridge = fake_bridge(agent.path(), "live-1", working);
    (agent, inbox, bridge)
}

#[tokio::test]
async fn the_real_source_writes_the_prompt_to_the_sessions_feed_inbox() {
    let (agent, inbox, bridge) = live_agent("gp", false);
    let env = Env::with_prompts(Arc::new(BridgePrompts::new(agent.path().to_owned())));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let request = signed_prompt(
        &env,
        &vector_key(),
        "live-1",
        ("00112233445566aa", 1),
        "Run the tests.",
        "idem-prompt-000001",
    );
    let expires = request["params"]["expires"].as_u64().unwrap();
    assert_eq!(conn.call(request).await, accepted());
    let files: Vec<_> = std::fs::read_dir(&inbox)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    assert_eq!(files.len(), 1);
    let action: Value = serde_json::from_slice(&std::fs::read(&files[0]).unwrap()).unwrap();
    assert_eq!(action["kind"], "send_prompt");
    assert_eq!(action["sessionId"], "live-1");
    assert_eq!(action["args"], json!({"text":"Run the tests."}));
    // Stamped with the signed time (expiry minus the 60 s window), not the write time, so a
    // replay after a restart is as old as the request really is.
    assert_eq!(
        action["createdAt"],
        gentle_remote_shell_client::inbox::iso_utc((expires - 60) * 1000)
    );
    drop(bridge);
}

#[tokio::test]
async fn a_real_working_session_gets_a_conflict_and_no_inbox_file() {
    let (agent, inbox, bridge) = live_agent("gq", true);
    let env = Env::with_prompts(Arc::new(BridgePrompts::new(agent.path().to_owned())));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let request = signed_prompt(
        &env,
        &vector_key(),
        "live-1",
        ("00112233445566aa", 1),
        "Run the tests.",
        "idem-prompt-000001",
    );
    assert_eq!(conn.call(request).await, json!({"error":"conflict"}));
    assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 1); // only `.owner`
    drop(bridge);
}

// ---- T39: the feed's own answer ----

/// The private outbox folders a running feed makes when its session starts.
fn make_outbox(agent: &std::path::Path) {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let outbox = agent.join("desktop/outbox/live-1");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&outbox)
        .unwrap();
    for dir in [agent.join("desktop/outbox"), outbox] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// A thread that plays the feed: once an action file shows up in the inbox it writes
/// `result(id, text)` to the outbox, as a private file, unless that gives nothing. The answer is
/// chosen by the prompt's text (each prompt of a test has its own), not by the order of arrival.
fn fake_feed(
    agent: &std::path::Path,
    count: usize,
    result: impl Fn(&str, &str) -> Option<Value> + Send + 'static,
) -> std::thread::JoinHandle<()> {
    use std::os::unix::fs::PermissionsExt;
    make_outbox(agent);
    let agent = agent.to_owned();
    let inbox = agent.join("desktop/inbox/live-1");
    let outbox = agent.join("desktop/outbox/live-1");
    std::thread::spawn(move || {
        let mut done = Vec::new();
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while done.len() < count && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
            let mut names: Vec<String> = std::fs::read_dir(&inbox)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
                .collect();
            names.sort();
            for name in names {
                let id = name.trim_end_matches(".json").to_owned();
                if done.contains(&id) {
                    continue;
                }
                done.push(id.clone());
                let action: Value =
                    serde_json::from_slice(&std::fs::read(inbox.join(&name)).unwrap()).unwrap();
                let text = action["args"]["text"].as_str().unwrap().to_owned();
                let Some(body) = result(&id, &text) else {
                    continue;
                };
                let file = outbox.join(format!("{id}.json"));
                std::fs::write(&file, format!("{body}\n")).unwrap();
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    })
}

/// The feed's answer, finished `age_secs` ago.
fn feed_result_aged(id: &str, code: Option<&str>, age_secs: u64) -> Value {
    let mut body = json!({"schema":"gentle-shell.desktop-action-result/v1","id":id,
        "sessionId":"live-1","kind":"send_prompt","ok":code.is_none(),
        "finishedAt":gentle_remote_shell_client::inbox::iso_utc((now_secs() - age_secs) * 1000)});
    match code {
        None => body["data"] = json!({"queued":false}),
        Some(code) => body["error"] = json!({"code":code,"message":"private words"}),
    }
    body
}

fn feed_result(id: &str, code: Option<&str>) -> Value {
    feed_result_aged(id, code, 0)
}

#[tokio::test]
async fn through_the_real_write_a_refusal_is_final_for_its_idem_and_never_leaks_into_another() {
    let (agent, inbox, bridge) = live_agent("gt", false);
    // Answers by arrival: a stale refusal; then, for the next action, a refusal that is a minute
    // old (left from some earlier attempt); then a real success.
    let feed = fake_feed(agent.path(), 3, |id, text| {
        Some(match text {
            "first" => feed_result(id, Some("stale")),
            "second" => feed_result_aged(id, Some("question_open"), 60),
            _ => feed_result(id, None),
        })
    });
    let prompts = BridgePrompts::new(agent.path().to_owned())
        .with_result_deadline(Duration::from_millis(600));
    let env = Env::with_prompts(Arc::new(prompts));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let ask = |env: &Env, n: u32| {
        signed_prompt(
            env,
            &vector_key(),
            "live-1",
            ("00112233445566aa", 1),
            ["", "first", "second", "third"][n as usize],
            &format!("idem-prompt-{n:06}"),
        )
    };
    let files = || {
        std::fs::read_dir(&inbox)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".json")
            })
            .count()
    };
    let first = ask(&env, 1);
    assert_eq!(conn.call(first.clone()).await, json!({"error":"expired"}));
    assert_eq!(files(), 1);
    // The same request again: the stored refusal, at once, and no second inbox write.
    let started = std::time::Instant::now();
    assert_eq!(conn.call(first).await, json!({"error":"expired"}));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(files(), 1);
    // A new idem is a new action; the old refusal on disk is not its answer, and a minute-old
    // answer for it is ignored (the feed was silent).
    assert_eq!(conn.call(ask(&env, 2)).await, accepted());
    assert_eq!(files(), 2);
    assert_eq!(conn.call(ask(&env, 3)).await, accepted());
    feed.join().unwrap();
    assert_eq!(
        prompt_notices(&env),
        [
            "Prompt not delivered: feed_stale",
            "Prompt not confirmed: feed_silent"
        ]
    );
    drop(bridge);
}

fn prompt_notices(env: &Env) -> Vec<String> {
    env.lines()
        .into_iter()
        .filter(|l| l.starts_with("Prompt not"))
        .collect()
}

#[tokio::test]
async fn a_refusal_from_the_feed_is_mapped_and_said_once_per_class_without_its_text() {
    let (agent, _inbox, bridge) = live_agent("gr", false);
    let codes = [
        (None, accepted()),
        (Some("question_open"), json!({"error":"conflict"})),
        (Some("question_open"), json!({"error":"conflict"})),
        (Some("session_compacting"), json!({"error":"conflict"})),
        (Some("stale"), json!({"error":"expired"})),
        (Some("invalid_action"), json!({"error":"invalid"})),
        (Some("terminal_command"), json!({"error":"invalid"})),
        (Some("brand_new_code"), json!({"error":"conflict"})),
    ];
    let answers: Vec<Option<&'static str>> = codes.iter().map(|(c, _)| *c).collect();
    let feed = fake_feed(agent.path(), codes.len(), move |id, text| {
        let n: usize = text.trim_start_matches("prompt ").parse().unwrap();
        Some(feed_result(id, answers[n]))
    });
    let env = Env::with_prompts(Arc::new(BridgePrompts::new(agent.path().to_owned())));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    for (n, (_, reply)) in codes.iter().enumerate() {
        let request = signed_prompt(
            &env,
            &vector_key(),
            "live-1",
            ("00112233445566aa", 1),
            &format!("prompt {n}"),
            &format!("idem-prompt-{n:06}"),
        );
        assert_eq!(&conn.call(request).await, reply, "{n}");
        // The write task is the one that tells; give it its turn before the next prompt.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    feed.join().unwrap();
    assert_eq!(
        prompt_notices(&env),
        [
            "Prompt not delivered: feed_question_open",
            "Prompt not delivered: feed_session_compacting",
            "Prompt not delivered: feed_stale",
            "Prompt not delivered: feed_invalid_action",
            "Prompt not delivered: feed_terminal_command",
            "Prompt not delivered: feed_other",
        ]
    );
    for line in env.lines() {
        assert!(!line.contains("private words") && !line.contains("brand_new"));
    }
    drop(bridge);
}

#[tokio::test]
async fn a_feed_that_stays_silent_is_accepted_with_one_notice() {
    let (agent, _inbox, bridge) = live_agent("gs", false);
    // A feed that makes its outbox but never answers: the wait runs to its deadline.
    make_outbox(agent.path());
    let prompts = BridgePrompts::new(agent.path().to_owned())
        .with_result_deadline(Duration::from_millis(200));
    let env = Env::with_prompts(Arc::new(prompts));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    for n in 0..2 {
        let request = signed_prompt(
            &env,
            &vector_key(),
            "live-1",
            ("00112233445566aa", 1),
            "Run the tests.",
            &format!("idem-prompt-{n:06}"),
        );
        assert_eq!(conn.call(request).await, accepted(), "{n}");
    }
    assert_eq!(prompt_notices(&env), ["Prompt not confirmed: feed_silent"]);
    drop(bridge);
}

#[tokio::test]
async fn a_feed_without_an_outbox_is_accepted_at_once_with_the_silent_notice() {
    // An older Gentle Shell writes no results, so there is nothing to wait for.
    let (agent, _inbox, bridge) = live_agent("gu", false);
    let env = Env::with_prompts(Arc::new(BridgePrompts::new(agent.path().to_owned())));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let request = signed_prompt(
        &env,
        &vector_key(),
        "live-1",
        ("00112233445566aa", 1),
        "Run the tests.",
        "idem-prompt-000001",
    );
    let started = std::time::Instant::now();
    assert_eq!(conn.call(request).await, accepted());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(prompt_notices(&env), ["Prompt not confirmed: feed_silent"]);
    drop(bridge);
}

// ---- T41: signed approvals ----

const BRIDGE_EPOCH: &str = "00112233445566aa";

/// A `permission.respond` request for `env`'s host key, signed with `key`. A caller that changes
/// a field afterwards breaks the signature.
fn signed_respond(
    env: &Env,
    key: &SigningKey,
    session: &str,
    decision: &str,
    (idem, expires): (&str, u64),
) -> Value {
    use gentle_remote_phone_request::{Decision, RespondFields, respond_message};
    use p256::ecdsa::{Signature, signature::Signer};
    use sha2::{Digest, Sha256};
    let fingerprint: [u8; 32] = Sha256::digest(env.host.public_key()).into();
    let message = respond_message(&RespondFields {
        host_fingerprint: &fingerprint,
        session_id: session,
        epoch: BRIDGE_EPOCH,
        revision: 7,
        request_id: "req-tool-1",
        host_nonce: &[0x5c; 32],
        digest: &[0xfe; 32],
        decision: Decision::parse(decision).unwrap(),
        expires,
        idem,
    });
    let sig: Signature = key.sign(&message);
    json!({"method":"permission.respond","params":{
        "session_id":session,"epoch":BRIDGE_EPOCH,"revision":7,"request_id":"req-tool-1",
        "host_nonce":"5c".repeat(32),"digest":"fe".repeat(32),"decision":decision,
        "expires":expires,"idem":idem,
        "sig":STANDARD.encode(sig.normalize_s().to_der().as_bytes())}})
}

fn respond_now(env: &Env, session: &str) -> Value {
    signed_respond(
        env,
        &vector_key(),
        session,
        "allow_once",
        ("idem-resp-tool-0001", now_secs() + 60),
    )
}

/// A scripted bridge seam: records what would be forwarded and answers with `verdict`.
struct FakeApprovals {
    calls: Mutex<Vec<(String, String, Value)>>,
    verdict: Mutex<Verdict>,
    /// When set, the forward waits for this before it answers.
    release: Option<Arc<Notify>>,
    entered: Notify,
    /// Runs inside `forward`, before it returns its future.
    on_forward: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl FakeApprovals {
    fn new(verdict: Verdict) -> Arc<Self> {
        Self::gated(verdict, None)
    }

    fn gated(verdict: Verdict, release: Option<Arc<Notify>>) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            verdict: Mutex::new(verdict),
            release,
            entered: Notify::new(),
            on_forward: Mutex::new(None),
        })
    }

    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl Approvals for FakeApprovals {
    fn forward(
        &self,
        session_id: &str,
        device_fingerprint: &str,
        request: gentle_remote_protocol::PermissionRespondRequest,
    ) -> Pending<'_, Verdict> {
        self.calls.lock().unwrap().push((
            session_id.to_owned(),
            device_fingerprint.to_owned(),
            serde_json::to_value(&request).unwrap(),
        ));
        if let Some(hook) = self.on_forward.lock().unwrap().take() {
            hook();
        }
        let verdict = *self.verdict.lock().unwrap();
        Box::pin(async move {
            self.entered.notify_one();
            if let Some(release) = &self.release {
                release.notified().await;
            }
            verdict
        })
    }
}

fn status_reply(status: &str) -> Value {
    json!({"result":{"status":status}})
}

const NO_TRUST_NOTICE: &str = "Approval not delivered: bridge_has_no_trust_config";
const TOO_OLD_NOTICE: &str = "Approval not delivered: bridge_too_old";

fn approval_notices(env: &Env) -> Vec<String> {
    env.lines()
        .into_iter()
        .filter(|l| l.starts_with("Approval not delivered"))
        .collect()
}

#[tokio::test]
async fn each_bridge_status_reaches_the_phone_as_its_own_reply_through_a_real_bridge_socket() {
    use sha2::{Digest, Sha256};
    let cases = [
        ("resolved", status_reply("resolved")),
        ("already_resolved", status_reply("already_resolved")),
        ("conflict", json!({"error":"conflict"})),
        ("expired", json!({"error":"expired"})),
        ("invalid", json!({"error":"invalid"})),
        ("unauthorized", json!({"error":"unauthorized"})),
        // A status this version does not know is a refusal.
        ("from_a_newer_bridge", json!({"error":"conflict"})),
    ];
    for (status, expected) in cases {
        let agent = tempfile::Builder::new()
            .prefix("gr")
            .tempdir_in("/tmp")
            .unwrap();
        let record = Arc::new(Mutex::new(Vec::new()));
        let frame = json!({"type":"permission_result","status":status});
        let bridge = fake_bridge_with(agent.path(), "live-1", false, Some((record.clone(), frame)));
        let env = Env::with_approvals(Arc::new(BridgeApprovals::new(agent.path().to_owned())));
        let phone = signing_phone(1);
        phone.pair(&env);
        let mut conn = admitted(&env, &phone).await;
        let request = respond_now(&env, "live-1");
        let sent = request["params"].clone();
        assert_eq!(conn.call(request).await, expected, "{status}");
        // Forwarded once, exactly as the phone sent it, naming the device by the hash of its key.
        let commands = record.lock().unwrap().clone();
        assert_eq!(commands.len(), 1, "{status}");
        assert_eq!(commands[0]["cmd"], "permission_respond");
        assert_eq!(commands[0]["request"], sent);
        assert_eq!(
            commands[0]["device_fingerprint"],
            hex::encode(Sha256::digest(phone.approval.as_bytes()))
        );
        assert_eq!(env.lines().len(), 1, "only the connection is reported");
        drop(bridge);
    }
}

#[tokio::test]
async fn a_bridge_without_trust_or_too_old_is_unauthorized_with_its_own_notice() {
    for (code, notice) in [
        ("read_only", NO_TRUST_NOTICE),
        ("unknown_command", TOO_OLD_NOTICE),
    ] {
        let agent = tempfile::Builder::new()
            .prefix("gt")
            .tempdir_in("/tmp")
            .unwrap();
        let record = Arc::new(Mutex::new(Vec::new()));
        let frame = json!({"type":"error","code":code,"message":"not served"});
        let bridge = fake_bridge_with(agent.path(), "live-1", false, Some((record, frame)));
        let env = Env::with_approvals(Arc::new(BridgeApprovals::new(agent.path().to_owned())));
        let phone = signing_phone(1);
        phone.pair(&env);
        let mut conn = admitted(&env, &phone).await;
        let reply = conn.call(respond_now(&env, "live-1")).await;
        assert_eq!(reply, json!({"error":"unauthorized"}), "{code}");
        assert_eq!(approval_notices(&env), [notice], "{code}");
        drop(bridge);
    }
}

#[tokio::test]
async fn the_no_trust_notice_is_said_once_per_streak_and_never_for_other_failures() {
    let approvals = FakeApprovals::new(Verdict::NoTrust);
    let env = Env::with_approvals(approvals.clone());
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let notices = || env.lines().iter().filter(|l| *l == NO_TRUST_NOTICE).count();
    for _ in 0..3 {
        let reply = conn.call(respond_now(&env, "live-1")).await;
        assert_eq!(reply, json!({"error":"unauthorized"}));
    }
    assert_eq!(notices(), 1);
    // A bridge that is unreachable is a conflict with its own class, said once per class.
    for (problem, name) in [
        (Problem::BridgeAbsent, "bridge_absent"),
        (Problem::BridgeUnavailable, "bridge_unavailable"),
        (Problem::BridgeError, "bridge_error"),
    ] {
        *approvals.verdict.lock().unwrap() = Verdict::Failed(problem);
        for _ in 0..2 {
            let reply = conn.call(respond_now(&env, "live-1")).await;
            assert_eq!(reply, json!({"error":"conflict"}));
        }
        let said = format!("Approval not delivered: {name}");
        assert_eq!(
            env.lines().iter().filter(|l| **l == said).count(),
            1,
            "{name}"
        );
    }
    // A forward that was written and not answered is `pending`, and says `bridge_unavailable`
    // only as the streak already has.
    *approvals.verdict.lock().unwrap() = Verdict::Unanswered;
    let reply = conn.call(respond_now(&env, "live-1")).await;
    assert_eq!(reply, json!({"error":"pending"}));
    assert_eq!(approval_notices(&env).len(), 4);
    assert_eq!(notices(), 1);
    // An answer from the bridge ends the streak: the notice is said again.
    *approvals.verdict.lock().unwrap() =
        Verdict::Status(gentle_remote_protocol::PermissionStatus::Resolved);
    assert_eq!(
        conn.call(respond_now(&env, "live-1")).await,
        status_reply("resolved")
    );
    *approvals.verdict.lock().unwrap() = Verdict::NoTrust;
    conn.call(respond_now(&env, "live-1")).await;
    assert_eq!(notices(), 2);
    for line in env.lines() {
        assert!(!line.contains("live-1") && !line.contains('/'), "{line}");
    }
}

#[tokio::test]
async fn a_request_that_fails_a_check_is_refused_before_any_bridge_contact() {
    let approvals = FakeApprovals::new(Verdict::Status(
        gentle_remote_protocol::PermissionStatus::Resolved,
    ));
    let env = Env::with_approvals(approvals.clone());
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let now = now_secs();
    let signed = |expires: u64| {
        signed_respond(
            &env,
            &vector_key(),
            "live-1",
            "allow_once",
            ("idem-resp-tool-0001", expires),
        )
    };
    let tweak = |field: &str, value: Value| {
        let mut request = signed(now + 60);
        request["params"][field] = value;
        request
    };
    let invalid = json!({"error":"invalid"});
    let mut extra = signed(now + 60);
    extra["params"]["extra"] = json!(1);
    let mut missing = signed(now + 60);
    missing["params"].as_object_mut().unwrap().remove("digest");
    let schema = [
        extra,
        missing,
        tweak("decision", json!("allow_always")),
        tweak("decision", json!("answer:01")),
        tweak("host_nonce", json!("5C".repeat(32))),
        tweak("digest", json!("fe")),
        tweak("idem", json!("short")),
        tweak("sig", json!("not base64!")),
        tweak("revision", json!("7")),
        tweak("session_id", json!("")),
    ];
    for request in schema {
        assert_eq!(conn.call(request.clone()).await, invalid, "{request}");
    }
    // The window, before the signature: a stale and a far-future expiry, even with a bad signature.
    let mut stale = signed(now - 100);
    stale["params"]["decision"] = json!("deny");
    for request in [stale, signed(now + 600)] {
        assert_eq!(conn.call(request).await, json!({"error":"expired"}));
    }
    // The signature: a changed field, another key, and another host.
    let other = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let by_other = signed_respond(
        &env,
        &other,
        "live-1",
        "allow_once",
        ("idem-resp-tool-0001", now + 60),
    );
    let other_host = Env::new();
    let for_other_host = respond_now(&other_host, "live-1");
    for request in [
        tweak("decision", json!("deny")),
        tweak("request_id", json!("req-tool-2")),
        tweak("digest", json!("ab".repeat(32))),
        by_other,
        for_other_host,
    ] {
        assert_eq!(conn.call(request).await, json!({"error":"unauthorized"}));
    }
    assert_eq!(approvals.calls(), 0);
    // The connection is still usable, and a good request does go through.
    assert_eq!(
        conn.call(respond_now(&env, "live-1")).await,
        status_reply("resolved")
    );
    assert_eq!(approvals.calls(), 1);
}

#[tokio::test]
async fn a_revoked_device_gets_no_reply_and_nothing_is_forwarded() {
    let approvals = FakeApprovals::new(Verdict::Status(
        gentle_remote_protocol::PermissionStatus::Resolved,
    ));
    let env = Env::with_approvals(approvals.clone());
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    env.apply(Change::Revoke(phone.approval.clone()));
    env.serve.poll_registry();
    conn.send_request(respond_now(&env, "live-1")).await;
    while let Some(Ok(frame)) = timeout(Duration::from_secs(5), conn.ws.next())
        .await
        .expect("the connection ends")
    {
        assert!(
            !frame.is_binary() && !frame.is_text(),
            "a frame reached a removed device"
        );
    }
    assert_eq!(approvals.calls(), 0);
}

#[tokio::test]
async fn without_approvals_enabled_permission_respond_is_unauthorized_and_unlisted() {
    let prompts = FakePrompts::new(None);
    let (env, _phone, mut conn) = prompter(&prompts).await;
    let reply = conn.call(respond_now(&env, "live-1")).await;
    assert_eq!(reply.to_string(), UNAUTHORIZED);
    let info = conn.call(json!({"method":"host.info"})).await;
    assert_eq!(
        info["result"]["features"],
        json!(["session.list", "session.subscribe", "session.prompt"])
    );
    // A host with neither is unchanged too.
    let env = Env::new();
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    assert_eq!(
        conn.call(respond_now(&env, "live-1")).await.to_string(),
        UNAUTHORIZED
    );
}

#[tokio::test]
async fn with_approvals_enabled_host_info_lists_the_method_and_steer_and_abort_stay_refused() {
    let approvals = FakeApprovals::new(Verdict::Failed(Problem::BridgeError));
    let env = Env::with_approvals(approvals.clone());
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let info = conn.call(json!({"method":"host.info"})).await;
    assert_eq!(
        info["result"]["features"],
        json!([
            "session.list",
            "session.subscribe",
            "session.prompt",
            "permission.respond"
        ])
    );
    for method in ["session.steer", "session.abort"] {
        let reply = conn.call(json!({"method":method,"params":{}})).await;
        assert_eq!(reply.to_string(), UNAUTHORIZED, "{method}");
    }
    assert_eq!(approvals.calls(), 0);
}

#[tokio::test]
async fn a_bridge_that_never_answers_a_response_is_a_conflict_at_the_deadline_and_the_connection_lives()
 {
    let agent = tempfile::Builder::new()
        .prefix("gh")
        .tempdir_in("/tmp")
        .unwrap();
    let bridge = hung_bridge(agent.path());
    // Discovery would give up on its own after its limits; here it is allowed far longer, so only
    // the deadline of the whole exchange can end it.
    let slow = Limits {
        per_session: Duration::from_secs(30),
        total: Duration::from_secs(30),
        ..Limits::default()
    };
    let approvals = BridgeApprovals::new(agent.path().to_owned())
        .with_limits(slow)
        .with_deadline(Duration::from_millis(300));
    let env = Env::with_approvals(Arc::new(approvals));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let started = std::time::Instant::now();
    assert_eq!(
        conn.call(respond_now(&env, "live-1")).await,
        json!({"error":"conflict"})
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        conn.call(json!({"method":"host.info"})).await["result"]["versions"],
        json!(["serve-provisional-1"])
    );
    // Nothing was written to this bridge, so the phone may use a new `idem`; the operator hears.
    assert_eq!(
        approval_notices(&env),
        ["Approval not delivered: bridge_unavailable"]
    );
    drop(bridge);
}

#[tokio::test]
async fn no_bridge_or_a_failing_one_is_a_conflict_with_its_own_notice() {
    // No bridge for the session at all.
    let agent = tempfile::Builder::new()
        .prefix("gn")
        .tempdir_in("/tmp")
        .unwrap();
    let env = Env::with_approvals(Arc::new(BridgeApprovals::new(agent.path().to_owned())));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let reply = conn.call(respond_now(&env, "live-1")).await;
    assert_eq!(reply, json!({"error":"conflict"}));
    assert_eq!(
        approval_notices(&env),
        ["Approval not delivered: bridge_absent"]
    );
    // A bridge that answers with another error frame.
    let agent = tempfile::Builder::new()
        .prefix("ge")
        .tempdir_in("/tmp")
        .unwrap();
    let frame = json!({"type":"error","code":"internal","message":"x"});
    let record = Arc::new(Mutex::new(Vec::new()));
    let bridge = fake_bridge_with(agent.path(), "live-1", false, Some((record, frame)));
    let env = Env::with_approvals(Arc::new(BridgeApprovals::new(agent.path().to_owned())));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let reply = conn.call(respond_now(&env, "live-1")).await;
    assert_eq!(reply, json!({"error":"conflict"}));
    assert_eq!(
        approval_notices(&env),
        ["Approval not delivered: bridge_error"]
    );
    drop(bridge);
}

#[tokio::test]
async fn a_bridge_that_hangs_up_after_reading_the_command_is_pending_and_before_it_a_conflict() {
    // After: the command may have taken effect, so the phone retries the same idem.
    // Before: nothing was written, so the phone may start over.
    for (frame, expected, wrote) in [
        (json!("close"), json!({"error":"pending"}), 1),
        (json!("close_before"), json!({"error":"conflict"}), 0),
    ] {
        let agent = tempfile::Builder::new()
            .prefix("gc")
            .tempdir_in("/tmp")
            .unwrap();
        let record = Arc::new(Mutex::new(Vec::new()));
        let bridge = fake_bridge_with(
            agent.path(),
            "live-1",
            false,
            Some((record.clone(), frame.clone())),
        );
        let env = Env::with_approvals(Arc::new(BridgeApprovals::new(agent.path().to_owned())));
        let phone = signing_phone(1);
        phone.pair(&env);
        let mut conn = admitted(&env, &phone).await;
        let reply = conn.call(respond_now(&env, "live-1")).await;
        assert_eq!(reply, expected, "{frame}");
        assert_eq!(record.lock().unwrap().len(), wrote, "{frame}");
        assert_eq!(approval_notices(&env).len(), 1, "{frame}");
        drop(bridge);
    }
}

#[tokio::test]
async fn a_deadline_after_the_command_was_written_is_pending_so_the_phone_retries_the_same_idem() {
    let agent = tempfile::Builder::new()
        .prefix("gw")
        .tempdir_in("/tmp")
        .unwrap();
    let record = Arc::new(Mutex::new(Vec::new()));
    // The bridge takes the command and never answers.
    let bridge = fake_bridge_with(
        agent.path(),
        "live-1",
        false,
        Some((record.clone(), Value::Null)),
    );
    let approvals =
        BridgeApprovals::new(agent.path().to_owned()).with_deadline(Duration::from_millis(800));
    let env = Env::with_approvals(Arc::new(approvals));
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    let reply = conn.call(respond_now(&env, "live-1")).await;
    assert_eq!(reply, json!({"error":"pending"}));
    assert_eq!(record.lock().unwrap().len(), 1, "the command was written");
    assert_eq!(
        approval_notices(&env),
        ["Approval not delivered: bridge_unavailable"]
    );
    assert_eq!(
        conn.call(json!({"method":"host.info"})).await["result"]["versions"],
        json!(["serve-provisional-1"])
    );
    drop(bridge);
}

/// The connection ends without a reply frame ever reaching the removed device.
async fn ends_without_a_reply(conn: &mut Conn) {
    while let Some(Ok(frame)) = timeout(Duration::from_secs(5), conn.ws.next())
        .await
        .expect("the connection ends")
    {
        assert!(
            !frame.is_binary() && !frame.is_text(),
            "a frame reached a removed device"
        );
    }
}

#[tokio::test]
async fn a_device_revoked_while_its_forward_is_in_flight_gets_no_reply() {
    let release = Arc::new(Notify::new());
    let approvals = FakeApprovals::gated(
        Verdict::Status(gentle_remote_protocol::PermissionStatus::Resolved),
        Some(release.clone()),
    );
    let env = Env::with_approvals(approvals.clone());
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    conn.send_request(respond_now(&env, "live-1")).await;
    timeout(Duration::from_secs(5), approvals.entered.notified())
        .await
        .expect("the forward started");
    env.apply(Change::Revoke(phone.approval.clone()));
    env.serve.poll_registry();
    // Even when the bridge answers now, nothing goes to the removed device.
    release.notify_one();
    ends_without_a_reply(&mut conn).await;
    assert_eq!(approvals.calls(), 1);
}

#[tokio::test]
async fn a_device_revoked_as_the_forward_starts_gets_no_reply() {
    // The removal lands inside the call that starts the forward: after the check that lets it
    // start, before anything is awaited. Its answer, which arrives at once, is not sent.
    let approvals = FakeApprovals::new(Verdict::Status(
        gentle_remote_protocol::PermissionStatus::Resolved,
    ));
    let env = Env::with_approvals(approvals.clone());
    let phone = signing_phone(1);
    phone.pair(&env);
    let mut conn = admitted(&env, &phone).await;
    env.apply(Change::Revoke(phone.approval.clone()));
    let serve = env.serve.clone();
    *approvals.on_forward.lock().unwrap() = Some(Box::new(move || serve.poll_registry()));
    conn.send_request(respond_now(&env, "live-1")).await;
    ends_without_a_reply(&mut conn).await;
}

#[tokio::test]
async fn a_session_that_is_gone_when_the_feed_reopens_ends_the_subscription() {
    let feeds = FakeFeeds::new();
    let s1 = feeds.session("s1", "e1", 3);
    let (_env, _phone, mut conn) = subscriber(&feeds).await;
    watch(&mut conn, "s1", "e1", 3).await;
    feeds.remove("s1");
    s1.push(Step::Reopen);
    assert_eq!(
        conn.next_frame().await,
        json!({"event":"session.ended","session_id":"s1"})
    );
    until("the feed is closed", || s1.live() == 0).await;
    assert_eq!(
        conn.call(unsubscribe("s1")).await,
        json!({"error":"not_found"})
    );
}
