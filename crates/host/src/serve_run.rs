//! `gentle-remote serve` (T38b): the relay control loop around [`Serve`].
//!
//! `relay::run_host` owns the control session and cannot attach data legs, so this drives
//! `assign`, `connect` and `next_event` itself. Each routed connection attaches on its own task
//! through a [`gentle_remote_relay::DataAttacher`], so the control socket keeps being read and a
//! peer that stays silent holds only its own attach (at most [`ATTACH_BUDGET`]). At most
//! [`MAX_PENDING`] attaches run at once, apart from the served-connection bound.
//! Connections the relay announced while the control was down (`pendingConns`) are not attached;
//! a phone whose attach was lost dials again.
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gentle_remote_relay::{
    BackoffConfig, ControlConfig, ControlEvent, ControlHandle, ControlSession, DataAttacher,
    HostIdentity, RelayError, ResumeState, TokenError, TokenIdentity, TokenProvider, assign,
    backoff::backoff_delay, connect, control::Splice, http_client,
};
use serde_json::Value;
use tokio::{
    sync::Semaphore,
    time::{Instant, MissedTickBehavior, interval, sleep},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    pair_transport::control_failure,
    relay_devices::{self, RelayDevices, Revoker},
    serve::Serve,
};

/// How often the registry file is checked for a change (and a failed read retried).
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// How long one data leg may take to attach and send its first frame.
pub const ATTACH_BUDGET: Duration = Duration::from_secs(5);
/// A control session must last this long before the reconnect delay starts over.
const STABLE: Duration = Duration::from_secs(30);
/// Data legs attaching at once, apart from the served-connection bound.
const MAX_PENDING: usize = 4;

const PRIVATE: &str = "relay token file must be private (0600 or stricter)";
const INVALID: &str = "invalid relay token";

/// Read and check a relay token file: private (0600 or stricter) and one well-formed JWT.
#[cfg(unix)]
pub fn read_token(path: &Path) -> Result<Zeroizing<String>, &'static str> {
    let bytes = gentle_remote_host_signer::read_blob(path).map_err(|_| PRIVATE)?;
    let jwt = std::str::from_utf8(&bytes).map_err(|_| INVALID)?.trim();
    let part = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    };
    if jwt.split('.').count() != 3
        || !jwt.split('.').all(part)
        || TokenIdentity::parse(jwt).is_err()
    {
        return Err(INVALID);
    }
    Ok(Zeroizing::new(jwt.to_owned()))
}

#[cfg(not(unix))]
pub fn read_token(_: &Path) -> Result<Zeroizing<String>, &'static str> {
    Err("relay token file permissions require Unix")
}

/// A token provider that re-reads its file on every call, so an operator (or a cron job) can
/// replace the file with a fresh token before the old one expires. It pins the identity of the
/// first token: a later token for another identity, or an expired one, fails that call.
pub struct FileTokens {
    path: PathBuf,
    identity: TokenIdentity,
}

impl std::fmt::Debug for FileTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileTokens").finish_non_exhaustive()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl FileTokens {
    pub fn open(path: &Path) -> Result<Self, &'static str> {
        let identity = Self::read(path, None)?.1;
        Ok(Self {
            path: path.to_owned(),
            identity,
        })
    }

    fn read(
        path: &Path,
        pinned: Option<&TokenIdentity>,
    ) -> Result<(Zeroizing<String>, TokenIdentity), &'static str> {
        let token = read_token(path)?;
        let identity = TokenIdentity::parse(&token).map_err(|_| INVALID)?;
        if pinned.is_some_and(|pinned| !pinned.same_identity(&identity)) {
            return Err("relay token file holds a token for another identity");
        }
        if identity.exp <= now_secs() {
            return Err("relay token file holds an expired token");
        }
        Ok((token, identity))
    }
}

impl TokenProvider for FileTokens {
    async fn token(&self) -> Result<String, TokenError> {
        Self::read(&self.path, Some(&self.identity))
            .map(|(token, _)| token.to_string())
            .map_err(|message| TokenError(message.into()))
    }
}

/// The `connId` and `connTicket` of a `conn-open` this command serves: any kind but `invite`
/// (invites belong to `pair`).
pub fn route(message: &Value) -> Option<(&str, &str)> {
    if message["type"] != "conn-open" || message["kind"].as_str().is_none_or(|k| k == "invite") {
        return None;
    }
    Some((message["connId"].as_str()?, message["connTicket"].as_str()?))
}

/// The reconnect schedule: jittered exponential delays that start over after a stable session.
pub struct Retry {
    cfg: BackoffConfig,
    attempt: u32,
}

impl Retry {
    pub fn new(cfg: BackoffConfig) -> Self {
        Self { cfg, attempt: 0 }
    }

    /// The wait before the next attempt; `unit` is the jitter in `[0, 1]`.
    pub fn delay(&mut self, unit: f64) -> Duration {
        let delay = backoff_delay(&self.cfg, self.attempt, unit);
        self.attempt = self.attempt.saturating_add(1);
        delay
    }

    /// A control session ended after `lived`.
    pub fn session_ended(&mut self, lived: Duration) {
        if lived >= STABLE {
            self.attempt = 0;
        }
    }
}

const HOST_FULL: &str = "Host full; connection refused before attach";
const ATTACH_FAILED: &str = "Attach failed; connection dropped";

/// Says a line once per streak: the same line again is quiet until `clear` or another line.
struct Announcer {
    status: Arc<dyn Fn(&str) + Send + Sync>,
    last: Mutex<Option<&'static str>>,
}

impl Announcer {
    fn new(status: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        Self {
            status,
            last: Mutex::new(None),
        }
    }

    fn note(&self, line: &'static str) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.replace(line) != Some(line) {
            (self.status)(line);
        }
    }

    fn clear(&self) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

const RENEWED: &str = "Phone reconnect credential renewed";
const RENEW_FAILED: &str =
    "Phone reconnect credential not renewed; it lapses 30 days after its last renewal";
/// Renewal requests whose answer is still awaited; the oldest is forgotten past this.
const MAX_RENEWALS: usize = 32;

/// Asks the relay to renew the 30-day resume credential of a phone that reconnected (T14a).
/// A `device-resume-confirm` goes out once per authenticated resume connection, from the
/// connection's own task after the proof was accepted. It never gates anything: a refusal, an
/// error or no answer only costs a static line (once per streak; an unanswered request is not
/// reported, the phone's credential then lapses on schedule).
struct Renewer {
    status: Arc<dyn Fn(&str) + Send + Sync>,
    notes: Announcer,
    inner: Mutex<RenewerState>,
}

#[derive(Default)]
struct RenewerState {
    handle: Option<ControlHandle>,
    sent: VecDeque<String>,
}

impl Renewer {
    fn new(status: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        Self {
            notes: Announcer::new(status.clone()),
            status,
            inner: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RenewerState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A control session is up.
    fn attach(&self, handle: ControlHandle) {
        self.lock().handle = Some(handle);
    }

    /// The control session ended; requests in flight are forgotten (the phone's next
    /// reconnect asks again).
    fn detach(&self) {
        *self.lock() = RenewerState::default();
    }

    /// Queue a renewal for the resume connection `conn_id`.
    fn confirm(&self, conn_id: &str) {
        let queued = {
            let mut inner = self.lock();
            let Some(handle) = inner.handle.clone() else {
                return;
            };
            let req = handle.confirm_resume(conn_id);
            if let Some(req) = &req {
                inner.sent.push_back(req.clone());
                if inner.sent.len() > MAX_RENEWALS {
                    inner.sent.pop_front();
                }
            }
            req.is_some()
        };
        if !queued {
            self.notes.note(RENEW_FAILED);
        }
    }

    /// Feed every control frame here; only answers to this renewer's own requests matter.
    fn observe(&self, frame: &Value) {
        let Some(req) = frame["reqId"].as_str() else {
            return;
        };
        {
            let mut inner = self.lock();
            let Some(at) = inner.sent.iter().position(|sent| sent == req) else {
                return;
            };
            inner.sent.remove(at);
        }
        if frame["type"].as_str() == Some("device-resume-confirmed") {
            // The relay answered: the streak is over. `renewed: false` means it had no need.
            self.notes.clear();
            if frame["renewed"] == true {
                (self.status)(RENEWED);
            }
        } else {
            self.notes.note(RENEW_FAILED);
        }
    }
}

/// The `connId` of a `conn-open` for a `resume` connection (the only kind that renews).
fn resume_basis(message: &Value) -> Option<&str> {
    if message["type"] != "conn-open" || message["kind"] != "resume" {
        return None;
    }
    message["connId"].as_str()
}

fn jitter() -> f64 {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_or(0.5, |()| {
        (u64::from_le_bytes(bytes) >> 11) as f64 / (1u64 << 53) as f64
    })
}

/// Where and how to connect.
pub struct RelayLink {
    /// The director origin that `/v1/assign` is called on.
    pub director: String,
    pub control: ControlConfig,
    pub backoff: BackoffConfig,
}

/// Serve until `cancel` fires: connect to the relay, attach each non-invite connection to
/// `serve`, and reconnect with backoff when the control connection drops. `status` receives the
/// relay lines (static text only). The registry is polled on its own task, so revocation keeps
/// working while the relay is down.
pub async fn run<P: TokenProvider>(
    serve: Arc<Serve>,
    host: Arc<HostIdentity>,
    link: RelayLink,
    provider: Arc<P>,
    status: impl Fn(&str) + Send + Sync + 'static,
    cancel: CancellationToken,
) {
    let status: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(status);
    let notes = Arc::new(Announcer::new(status.clone()));
    let pending = Arc::new(Semaphore::new(MAX_PENDING));
    let renewer = Arc::new(Renewer::new(status.clone()));
    // Revokes the relay credentials of phones that left the registry (start and every reload).
    let revoker = Arc::new(Revoker::new(
        RelayDevices::new(relay_devices::beside(serve.registry_path())),
        status.clone(),
    ));
    let RelayLink {
        director,
        control: cfg,
        backoff,
    } = link;
    let poller = tokio::spawn({
        let (serve, cancel, revoker) = (serve.clone(), cancel.clone(), revoker.clone());
        async move {
            let mut tick = interval(POLL_INTERVAL);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    _ = tick.tick() => {
                        serve.poll_registry();
                        revoker.sweep(&serve);
                    }
                }
            }
        }
    });
    let http = http_client();
    let mut retry = Retry::new(backoff.clone());
    let mut resume: Option<ResumeState> = None;
    let mut connected_before = false;
    // The last failure announced; a streak of the same failure is announced once.
    let mut announced: Option<&'static str> = None;
    while !cancel.is_cancelled() {
        let attempt = async {
            let assignment = assign(
                &http,
                &director,
                provider.as_ref(),
                host.relay_host_id(),
                connected_before,
                &backoff,
                &cfg.transport,
                &cancel,
            )
            .await
            .map_err(|e| (failure_message(&e, true), e))?;
            connect(
                &host,
                &assignment,
                provider.clone(),
                &mut resume,
                &cfg,
                &cancel,
            )
            .await
            .map_err(|e| (failure_message(&e, false), e))
        };
        match attempt.await {
            Err((_, RelayError::Cancelled)) => break,
            Err((message, _)) => {
                if announced.replace(message) != Some(message) {
                    status(&format!("{message}; retrying"));
                }
            }
            Ok(mut session) => {
                (connected_before, announced) = (true, None);
                status("Relay connected");
                let started = Instant::now();
                revoker.attach(session.handle());
                renewer.attach(session.handle());
                drive(&mut session, &serve, &pending, &notes, &revoker, &renewer).await;
                revoker.detach();
                renewer.detach();
                resume = session.take_resume_state();
                retry.session_ended(started.elapsed());
                if cancel.is_cancelled() {
                    break;
                }
                status("Relay connection lost; reconnecting");
            }
        }
        tokio::select! {
            () = cancel.cancelled() => break,
            () = sleep(retry.delay(jitter())) => {}
        }
    }
    poller.abort();
}

/// What the operator is told about a failed attempt; never peer or token detail.
fn failure_message(error: &RelayError, assigning: bool) -> &'static str {
    match error {
        RelayError::Token(_) => {
            "relay token file is unusable (it must be private, unexpired and for this host)"
        }
        _ if assigning && !error.likely_proxy_block() => "relay assignment failed",
        _ => control_failure(error),
    }
}

/// The part of a control session that `drive` uses; a seam so the loop can be tested without a
/// relay.
trait Control {
    type Attacher: Attach;
    async fn next_event(&mut self) -> ControlEvent;
    fn attacher(&self) -> Self::Attacher;
}

/// Attaches one data leg, within [`ATTACH_BUDGET`].
trait Attach: Send + 'static {
    fn attach(
        &self,
        conn_id: &str,
        ticket: &str,
    ) -> impl Future<Output = Result<Splice, RelayError>> + Send;
}

impl<P: TokenProvider> Control for ControlSession<P> {
    type Attacher = DataAttacher;

    async fn next_event(&mut self) -> ControlEvent {
        ControlSession::next_event(self).await
    }

    fn attacher(&self) -> DataAttacher {
        self.data_attacher()
    }
}

impl Attach for DataAttacher {
    async fn attach(&self, conn_id: &str, ticket: &str) -> Result<Splice, RelayError> {
        let deadline = Instant::now() + ATTACH_BUDGET;
        self.attach_data(conn_id, ticket, deadline, ATTACH_BUDGET, None)
            .await
    }
}

/// Pump one control session until it closes. Each routed connection attaches and is served on
/// its own task, so a peer that never speaks costs the control socket nothing. At either bound
/// the relay's own attach deadline retires the connection.
async fn drive<C: Control>(
    session: &mut C,
    serve: &Arc<Serve>,
    pending: &Arc<Semaphore>,
    notes: &Arc<Announcer>,
    revoker: &Revoker,
    renewer: &Arc<Renewer>,
) {
    loop {
        let message = match session.next_event().await {
            ControlEvent::Message(message) => message,
            ControlEvent::Closed(_) => return,
        };
        revoker.observe(&message);
        renewer.observe(&message);
        let Some((conn_id, ticket)) = route(&message) else {
            continue;
        };
        let Ok(waiting) = pending.clone().try_acquire_owned() else {
            notes.note(HOST_FULL);
            continue;
        };
        let Some(slot) = serve.try_slot() else {
            notes.note(HOST_FULL);
            continue;
        };
        let (conn_id, ticket) = (conn_id.to_owned(), ticket.to_owned());
        let basis = resume_basis(&message).map(str::to_owned);
        let attacher = session.attacher();
        let (serve, notes, renewer) = (serve.clone(), notes.clone(), renewer.clone());
        tokio::spawn(async move {
            let attached = attacher.attach(&conn_id, &ticket).await;
            drop(waiting);
            match attached {
                Ok((data, first)) => {
                    notes.clear();
                    // Renew only once the phone has proved its connection key.
                    let renew = || {
                        if let Some(basis) = &basis {
                            renewer.confirm(basis);
                        }
                    };
                    serve.serve_connection_with(slot, first, data, renew).await;
                }
                Err(RelayError::Cancelled) => {}
                Err(_) => notes.note(ATTACH_FAILED),
            }
        });
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use gentle_remote_relay::CloseReason;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn jwt(sub: &str, exp: u64) -> String {
        let payload = URL_SAFE_NO_PAD.encode(json!({"sub":sub,"prof":"p","exp":exp}).to_string());
        format!("aGVhZGVy.{payload}.c2ln")
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn write(path: &Path, contents: &str, mode: u32) {
        std::fs::write(path, contents).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn file() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        (dir, path)
    }

    #[tokio::test]
    async fn the_token_file_is_re_read_on_every_call() {
        let (_dir, path) = file();
        let first = jwt("u", now() + 600);
        write(&path, &format!("{first}\n"), 0o600);
        let tokens = FileTokens::open(&path).unwrap();
        assert_eq!(tokens.token().await.unwrap(), first);
        // A rewritten file for the same identity is picked up by the next call.
        let second = jwt("u", now() + 900);
        write(&path, &second, 0o600);
        assert_eq!(tokens.token().await.unwrap(), second);
        assert_eq!(tokens.token().await.unwrap(), second);
    }

    #[tokio::test]
    async fn a_bad_mode_an_expired_token_or_another_identity_fails_the_call_and_recovers() {
        let (_dir, path) = file();
        let good = jwt("u", now() + 600);
        write(&path, &good, 0o600);
        let tokens = FileTokens::open(&path).unwrap();
        let cases = [
            (
                good.clone(),
                0o644,
                "relay token file must be private (0600 or stricter)",
            ),
            (
                jwt("u", now() - 1),
                0o600,
                "relay token file holds an expired token",
            ),
            (
                jwt("other", now() + 600),
                0o600,
                "relay token file holds a token for another identity",
            ),
            ("not a token".into(), 0o600, "invalid relay token"),
        ];
        for (contents, mode, message) in cases {
            write(&path, &contents, mode);
            let error = tokens.token().await.unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("token provider failed: {message}")
            );
            assert!(!format!("{error} {error:?}").contains(&contents));
        }
        // Each failure is only that call's: the next good file works again.
        write(&path, &good, 0o600);
        assert_eq!(tokens.token().await.unwrap(), good);
    }

    #[test]
    fn opening_refuses_a_bad_mode_and_an_expired_token_and_never_shows_the_token() {
        let (_dir, path) = file();
        let token = jwt("u", now() + 600);
        write(&path, &token, 0o640);
        assert_eq!(
            FileTokens::open(&path).err(),
            Some("relay token file must be private (0600 or stricter)")
        );
        let expired = jwt("u", now() - 5);
        write(&path, &expired, 0o600);
        assert_eq!(
            FileTokens::open(&path).err(),
            Some("relay token file holds an expired token")
        );
        write(&path, &token, 0o600);
        let tokens = FileTokens::open(&path).unwrap();
        let shown = format!("{tokens:?}");
        assert!(!shown.contains(&token) && !shown.contains(token.split('.').nth(1).unwrap()));
    }

    /// A control session that yields what the test sends and ends when cancelled, as the real
    /// one does.
    struct Fake {
        events: tokio::sync::mpsc::UnboundedReceiver<ControlEvent>,
        cancel: CancellationToken,
        attach: FakeAttach,
    }

    #[derive(Clone)]
    struct FakeAttach {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        fail: bool,
    }

    impl Control for Fake {
        type Attacher = FakeAttach;

        async fn next_event(&mut self) -> ControlEvent {
            tokio::select! {
                () = self.cancel.cancelled() => ControlEvent::Closed(CloseReason::Cancelled),
                event = self.events.recv() => {
                    event.unwrap_or(ControlEvent::Closed(CloseReason::Cancelled))
                }
            }
        }

        fn attacher(&self) -> FakeAttach {
            self.attach.clone()
        }
    }

    impl Attach for FakeAttach {
        async fn attach(&self, _: &str, _: &str) -> Result<Splice, RelayError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fail {
                return Err(RelayError::DataUpgrade);
            }
            std::future::pending().await
        }
    }

    struct Drive {
        _dir: tempfile::TempDir,
        serve: Arc<Serve>,
        events: Arc<Mutex<Vec<String>>>,
        status: Arc<Mutex<Vec<String>>>,
        notes: Arc<Announcer>,
        cancel: CancellationToken,
        send: tokio::sync::mpsc::UnboundedSender<ControlEvent>,
        fake: Option<Fake>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        /// What `drive` queued on the control session's command queue.
        queue: tokio::sync::mpsc::UnboundedReceiver<Value>,
        renewer: Arc<Renewer>,
    }

    fn drive_harness(fail: bool) -> Drive {
        use gentle_remote_host_signer::SoftwareSigner;
        use gentle_remote_registry_writer::{DeviceList, RegistryWriter};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        RegistryWriter::create(&path, &SoftwareSigner::generate(), DeviceList::default()).unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let serve = Serve::open(path, Arc::new(HostIdentity::generate()), {
            let events = events.clone();
            move |event| events.lock().unwrap().push(event.line())
        })
        .unwrap();
        let status = Arc::new(Mutex::new(Vec::new()));
        let notes = Arc::new(Announcer::new({
            let status = status.clone();
            Arc::new(move |line: &str| status.lock().unwrap().push(line.to_owned()))
        }));
        let (send, receive) = tokio::sync::mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let renewer = Arc::new(Renewer::new(Arc::new(|_: &str| {})));
        let (handle, queue) = ControlHandle::channel();
        renewer.attach(handle);
        let fake = Fake {
            events: receive,
            cancel: cancel.clone(),
            attach: FakeAttach {
                calls: calls.clone(),
                fail,
            },
        };
        Drive {
            _dir: dir,
            serve,
            events,
            status,
            notes,
            cancel,
            send,
            fake: Some(fake),
            calls,
            queue,
            renewer,
        }
    }

    impl Drive {
        fn conn_open(&self) {
            let open = json!({"type":"conn-open","kind":"resume","connId":"c1","connTicket":"t"});
            let _ = self.send.send(ControlEvent::Message(open));
        }

        /// Run `drive` beside `scenario`, which cancels at its end; `drive` must then return.
        async fn run(&mut self, scenario: impl Future<Output = ()>) {
            let pending = Arc::new(Semaphore::new(MAX_PENDING));
            let mut fake = self.fake.take().unwrap();
            let revoker = Revoker::new(
                RelayDevices::new(relay_devices::beside(self.serve.registry_path())),
                Arc::new(|_: &str| {}),
            );
            let driven = drive(
                &mut fake,
                &self.serve,
                &pending,
                &self.notes,
                &revoker,
                &self.renewer,
            );
            let scenario = async {
                scenario.await;
                self.cancel.cancel();
            };
            let both = async { tokio::join!(driven, scenario) };
            tokio::time::timeout(Duration::from_secs(5), both)
                .await
                .expect("drive ends once the session is cancelled");
        }
    }

    #[tokio::test]
    async fn cancellation_ends_drive_while_it_waits_for_the_next_event() {
        let mut harness = drive_harness(false);
        let cancel = harness.cancel.clone();
        harness
            .run(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(!cancel.is_cancelled());
            })
            .await;
        assert_eq!(harness.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_fifth_attach_is_refused_before_attaching_and_announced_once() {
        let mut harness = drive_harness(false);
        let (events, calls, status) = (
            harness.events.clone(),
            harness.calls.clone(),
            harness.status.clone(),
        );
        for _ in 0..6 {
            harness.conn_open();
        }
        harness
            .run(tokio::time::sleep(Duration::from_millis(200)))
            .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert_eq!(*status.lock().unwrap(), [HOST_FULL]);
        // The attach bound refused them; the connection bound was never asked.
        assert!(events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_attaches_are_announced_once_per_streak() {
        let mut harness = drive_harness(true);
        let (calls, status) = (harness.calls.clone(), harness.status.clone());
        let send = harness.send.clone();
        let scenario = async move {
            for _ in 0..3 {
                let open =
                    json!({"type":"conn-open","kind":"resume","connId":"c1","connTicket":"t"});
                let _ = send.send(ControlEvent::Message(open));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        harness.run(scenario).await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(*status.lock().unwrap(), [ATTACH_FAILED]);
    }

    #[tokio::test]
    async fn nothing_is_confirmed_before_a_resume_connection_has_authenticated() {
        // Attached and served connections that never authenticate (a pending attach, a failed
        // one) and an invite connection queue no `device-resume-confirm`.
        for fail in [false, true] {
            let mut harness = drive_harness(fail);
            harness.conn_open();
            let invite = json!({"type":"conn-open","kind":"invite","connId":"c2","connTicket":"t"});
            let _ = harness.send.send(ControlEvent::Message(invite));
            harness
                .run(tokio::time::sleep(Duration::from_millis(150)))
                .await;
            assert_eq!(harness.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert!(harness.queue.try_recv().is_err());
        }
    }

    #[test]
    fn only_a_resume_connection_names_a_basis_to_confirm() {
        let open =
            |kind: Value| json!({"type":"conn-open","connId":"c1","connTicket":"t","kind":kind});
        assert_eq!(resume_basis(&open(json!("resume"))), Some("c1"));
        for other in [json!("invite"), json!("other"), json!(null)] {
            assert_eq!(resume_basis(&open(other)), None);
        }
        assert_eq!(resume_basis(&json!({"type":"drain","kind":"resume"})), None);
    }

    fn renewer() -> (
        Renewer,
        tokio::sync::mpsc::UnboundedReceiver<Value>,
        Arc<Mutex<Vec<String>>>,
    ) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let renewer = Renewer::new({
            let lines = lines.clone();
            Arc::new(move |line: &str| lines.lock().unwrap().push(line.to_owned()))
        });
        let (handle, queue) = ControlHandle::channel();
        renewer.attach(handle);
        (renewer, queue, lines)
    }

    #[test]
    fn a_confirm_is_queued_once_per_call_and_only_while_a_control_session_is_attached() {
        let (renewer, mut queue, _) = renewer();
        renewer.confirm("c1");
        let frame = queue.try_recv().unwrap();
        assert_eq!(frame["type"], "device-resume-confirm");
        assert_eq!(frame["basisConnId"], "c1");
        assert!(queue.try_recv().is_err());
        renewer.detach();
        renewer.confirm("c2");
        assert!(queue.try_recv().is_err());
    }

    #[test]
    fn a_renewal_is_said_and_a_failure_once_per_streak_never_with_peer_text() {
        let (renewer, mut queue, lines) = renewer();
        let answer = |queue: &mut tokio::sync::mpsc::UnboundedReceiver<Value>,
                      renewer: &Renewer,
                      body: Value| {
            renewer.confirm("c1");
            let req = queue.try_recv().unwrap()["reqId"].clone();
            let mut frame = body;
            frame["reqId"] = req;
            renewer.observe(&frame);
        };
        let error = json!({"type":"control-error","code":"secret-detail"});
        answer(&mut queue, &renewer, error.clone());
        answer(&mut queue, &renewer, error.clone());
        // An answer that did not extend the credential (`renewed: false`) is quiet but ends the streak.
        answer(
            &mut queue,
            &renewer,
            json!({"type":"device-resume-confirmed","renewed":false}),
        );
        answer(&mut queue, &renewer, error.clone());
        answer(
            &mut queue,
            &renewer,
            json!({"type":"device-resume-confirmed","renewed":true}),
        );
        answer(&mut queue, &renewer, error);
        assert_eq!(
            *lines.lock().unwrap(),
            [RENEW_FAILED, RENEW_FAILED, RENEWED, RENEW_FAILED],
            "a streak is said once; any answer from the relay ends it"
        );
        assert!(!lines.lock().unwrap().iter().any(|l| l.contains("secret")));
    }

    #[test]
    fn an_answer_to_another_request_or_without_an_id_is_ignored() {
        let (renewer, mut queue, lines) = renewer();
        renewer.confirm("c1");
        let _ = queue.try_recv().unwrap();
        for frame in [
            json!({"type":"device-resume-confirmed","reqId":"someone-else","renewed":true}),
            json!({"type":"control-error"}),
            json!({"type":"device-revoked","reqId":"someone-else"}),
        ] {
            renewer.observe(&frame);
        }
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn an_html_block_on_assign_gets_the_proxy_text() {
        let blocked = failure_message(&RelayError::AssignProxyBlock(403), true);
        assert!(blocked.contains("HTTP 403 and an HTML page"), "{blocked}");
        let blocked = failure_message(&RelayError::AssignProxyBlock(407), true);
        assert!(blocked.contains("HTTP 407 and an HTML page"), "{blocked}");
        assert_eq!(
            failure_message(&RelayError::AssignStatus(403), true),
            "relay assignment failed"
        );
    }

    #[test]
    fn a_streak_of_the_same_line_is_announced_once() {
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let announcer = Announcer::new({
            let lines = lines.clone();
            Arc::new(move |line: &str| lines.lock().unwrap().push(line.to_owned()))
        });
        for line in ["a", "a", "b", "a", "a"] {
            announcer.note(line);
        }
        announcer.clear();
        announcer.note("a");
        assert_eq!(*lines.lock().unwrap(), ["a", "b", "a", "a"]);
    }

    #[test]
    fn token_trouble_is_named_and_other_failures_stay_generic() {
        let token = RelayError::Token(TokenError("secret detail".into()));
        for assigning in [true, false] {
            assert_eq!(
                failure_message(&token, assigning),
                "relay token file is unusable (it must be private, unexpired and for this host)"
            );
        }
        let dial = RelayError::Dial("secret.example".into());
        assert_eq!(failure_message(&dial, true), "relay assignment failed");
        assert_eq!(
            failure_message(&dial, false),
            "relay control connection failed"
        );
    }

    #[test]
    fn only_a_non_invite_open_with_a_connection_is_routed() {
        let open =
            |kind: Value| json!({"type":"conn-open","connId":"c1","connTicket":"t1","kind":kind});
        assert_eq!(route(&open(json!("resume"))), Some(("c1", "t1")));
        assert_eq!(route(&open(json!("invite"))), None);
        assert_eq!(route(&open(json!(null))), None);
        assert_eq!(route(&json!({"type":"drain"})), None);
        let mut incomplete = open(json!("resume"));
        incomplete.as_object_mut().unwrap().remove("connTicket");
        assert_eq!(route(&incomplete), None);
    }

    #[test]
    fn reconnect_delays_grow_and_a_stable_session_resets_them() {
        let cfg = BackoffConfig {
            base: Duration::from_secs(1),
            cap: Duration::from_secs(8),
            max_attempts: 8,
        };
        let mut retry = Retry::new(cfg);
        let secs = |retry: &mut Retry| retry.delay(1.0).as_secs();
        assert_eq!(
            [
                secs(&mut retry),
                secs(&mut retry),
                secs(&mut retry),
                secs(&mut retry),
                secs(&mut retry)
            ],
            [1, 2, 4, 8, 8]
        );
        // A session that ended at once (a relay that accepts and drops) does not reset it.
        retry.session_ended(Duration::from_secs(1));
        assert_eq!(secs(&mut retry), 8);
        retry.session_ended(STABLE);
        assert_eq!(secs(&mut retry), 1);
        // Jitter keeps the delay within [d/2, d].
        let mut retry = Retry::new(BackoffConfig::default());
        assert_eq!(retry.delay(0.0), Duration::from_millis(500));
    }
}
