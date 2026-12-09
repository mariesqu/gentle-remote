//! Harness: our issuer (JWKS on loopback), the unmodified pinned relay run natively, a TCP proxy
//! for network-drop tests and a host runner. Read-only use of `spikes/01-relay-identity`: the
//! relay is started by that directory's `run-relay.sh` on its already prepared `work/` copy of the
//! pinned `spikes/.upstream/orca` source; nothing under `spikes/` is written.
//!
//! Opt-in external mode: with `RELAY_IT_TARGET=compose|remote` the same tests run against an
//! already deployed relay + issuer (see [`External`] and README.md) instead of the native relay.
#![allow(dead_code)]
use std::{
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gentle_remote_issuer::{KeyStore, MintRequest, serve};
use gentle_remote_relay::{
    HostConfig, HostEvent, HostIdentity, RelayError, TokenError, TokenProvider, TransportPolicy,
    run_host,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::mpsc,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

pub const SUB: &str = "it-user";
pub const PROF: &str = "it-profile";

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn spike_dir() -> PathBuf {
    repo_root().join("spikes/01-relay-identity")
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn tool_ok(cmd: &str) -> bool {
    std::process::Command::new(cmd)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Why the integration environment is unusable, or `None` when it is ready.
pub fn missing_prerequisite() -> Option<String> {
    if target().is_some() {
        // External mode needs no local relay build; its inputs are validated by `target()`.
        return None;
    }
    if !tool_ok("node") {
        return Some("node is not on PATH (Node 24 is required to run the relay)".into());
    }
    if !tool_ok("pnpm") {
        return Some(
            "pnpm is not on PATH (needed once to run spikes/01-relay-identity/setup.sh)".into(),
        );
    }
    let spike = spike_dir();
    let needed = [
        "run-relay.sh",
        "work/cloud/apps/relay/src/index.ts",
        "work/cloud/node_modules/tsx",
        "work/cloud/packages/relay-contract/dist",
        "work/cloud/packages/postgres-schema/dist",
    ];
    for p in needed {
        if !spike.join(p).exists() {
            return Some(format!(
                "relay build missing: spikes/01-relay-identity/{p}; run spikes/01-relay-identity/setup.sh"
            ));
        }
    }
    if !repo_root()
        .join("spikes/.upstream/orca/cloud/apps/relay")
        .exists()
    {
        return Some("pinned upstream checkout spikes/.upstream/orca is missing".into());
    }
    None
}

/// Fails the test with a clear message when the environment is not prepared.
/// Fails by default; `RELAY_IT_ALLOW_SKIP=1` turns it into a visible skip (`RELAY_IT_REQUIRE=1` wins).
#[macro_export]
macro_rules! require_env {
    () => {
        if let Some(why) = $crate::common::missing_prerequisite() {
            if !$crate::common::skip_allowed(
                std::env::var("RELAY_IT_ALLOW_SKIP").ok().as_deref(),
                std::env::var("RELAY_IT_REQUIRE").ok().as_deref(),
            ) {
                panic!(
                    "relay integration prerequisites missing: {why} (set RELAY_IT_ALLOW_SKIP=1 to skip instead)"
                );
            }
            eprintln!("SKIPPED relay integration test (RELAY_IT_ALLOW_SKIP): {why}");
            return;
        }
    };
}

// ---- our issuer ----

pub struct IssuerServer {
    pub dir: tempfile::TempDir,
    pub store: KeyStore,
    pub origin: String,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl IssuerServer {
    /// Generates a fresh key file and serves its JWKS on a loopback port. The `iss` claim is the
    /// served origin, which is also what the relay is told to trust.
    pub async fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind issuer");
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let path = dir.path().join("keys").join("issuer-keys.json");
        let store = KeyStore::new(&path);
        store.generate(&origin, unix_now()).expect("generate keys");
        let stop = CancellationToken::new();
        let s2 = stop.clone();
        let task = tokio::spawn(async move {
            let _ = serve(listener, path, async move { s2.cancelled().await }).await;
        });
        Self {
            dir,
            store,
            origin,
            stop,
            task,
        }
    }
}

impl Drop for IssuerServer {
    fn drop(&mut self) {
        self.stop.cancel();
        self.task.abort();
    }
}

/// Where tokens come from: the issuer key file (native mode, and external mode when the operator
/// shares a key file) or an operator-supplied command (`RELAY_IT_TOKEN_CMD`).
#[derive(Clone)]
pub enum Source {
    Key(KeyStore),
    Cmd(String),
}

/// Mints tokens on every call (so rotations are picked up) and records the `kid` of each token.
pub struct KeyProvider {
    source: Source,
    req: MintRequest,
    pub ttl: u64,
    purpose: Option<String>,
    pub kids: Mutex<Vec<String>>,
}

impl KeyProvider {
    pub fn new(store: &KeyStore, host: &HostIdentity, ttl: u64) -> Arc<Self> {
        Self::build(&Source::Key(store.clone()), host, ttl, None)
    }

    pub fn from_source(source: &Source, host: &HostIdentity, ttl: u64) -> Arc<Self> {
        Self::build(source, host, ttl, None)
    }

    fn build(source: &Source, host: &HostIdentity, ttl: u64, purpose: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            source: source.clone(),
            req: MintRequest {
                sub: SUB.into(),
                prof: PROF.into(),
                org: None,
                relay_host_id: host.relay_host_id().to_owned(),
            },
            ttl,
            purpose,
            kids: Mutex::default(),
        })
    }

    /// Tokens signed by a published key but carrying another `purpose` claim.
    pub fn with_purpose(
        store: &KeyStore,
        host: &HostIdentity,
        ttl: u64,
        purpose: &str,
    ) -> Arc<Self> {
        Self::build(
            &Source::Key(store.clone()),
            host,
            ttl,
            Some(purpose.to_owned()),
        )
    }

    pub fn minted(&self) -> Vec<String> {
        self.kids.lock().unwrap().clone()
    }
}

/// Runs the operator's token command (`sh -c`) with the host id and ttl in its environment and
/// returns the JWT it prints. The token is never echoed: errors carry only the exit status and a
/// bounded stderr excerpt.
async fn run_token_cmd(cmd: &str, host_id: &str, ttl: u64) -> Result<String, TokenError> {
    run_token_cmd_within(cmd, host_id, ttl, TOKEN_CMD_LIMIT).await
}

/// Bound on one `RELAY_IT_TOKEN_CMD` run (documented in the README).
pub const TOKEN_CMD_LIMIT: Duration = Duration::from_secs(10);
/// Bounds on the other operator commands: restart (relay must be healthy again) and the rest.
pub const RESTART_CMD_LIMIT: Duration = Duration::from_secs(120);
pub const CMD_LIMIT: Duration = Duration::from_secs(30);

/// Runs `sh -c cmd` in its own process group and returns its output. On timeout the whole group
/// is killed and the error names `label`.
pub async fn run_cmd(
    label: &str,
    cmd: &str,
    env: &[(&str, &str)],
    limit: Duration,
) -> Result<std::process::Output, String> {
    let mut c = Command::new("sh");
    c.arg("-c")
        .arg(cmd)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = spawn_grouped(c).map_err(|e| format!("{label} did not start: {e}"))?;
    // Kills the whole group when this future is dropped, not only on our own timeout: a caller's
    // shorter timeout cancels us, and `kill_on_drop` reaches only the `sh`, not e.g. its ssh.
    let mut guard = GroupGuard(child.id());
    match tokio::time::timeout(limit, child.wait_with_output()).await {
        Ok(Ok(out)) => {
            guard.disarm(); // exited: its group id may be reused, never signal it
            Ok(out)
        }
        Ok(Err(e)) => Err(format!("{label} failed: {e}")),
        Err(_) => Err(format!("{label} timed out after {limit:?}")),
    }
}

/// SIGKILLs the process group of a spawned command on drop unless disarmed.
struct GroupGuard(Option<u32>);

impl GroupGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            kill_group(pid);
        }
    }
}

/// `run_cmd` returning stdout; a failure carries the status and a bounded stderr excerpt only.
async fn run_sh(
    label: &str,
    cmd: &str,
    env: &[(&str, &str)],
    limit: Duration,
) -> Result<String, String> {
    let out = run_cmd(label, cmd, env, limit).await?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let err: String = err.chars().take(300).collect();
    Err(format!("{label} failed ({}): {err}", out.status))
}

/// [`run_token_cmd`] with an explicit time limit (tests shorten it).
pub async fn run_token_cmd_within(
    cmd: &str,
    host_id: &str,
    ttl: u64,
    limit: Duration,
) -> Result<String, TokenError> {
    let ttl = ttl.to_string();
    let env = [
        ("RELAY_IT_HOST_ID", host_id),
        ("RELAY_IT_TTL", ttl.as_str()),
        ("RELAY_IT_SUB", SUB),
        ("RELAY_IT_PROF", PROF),
    ];
    let out = run_sh("token command", cmd, &env, limit)
        .await
        .map_err(TokenError)?;
    let token = out.trim().to_owned();
    if token.split('.').count() != 3 || token.contains(char::is_whitespace) {
        return Err(TokenError(
            "token command did not print exactly one JWT on stdout".into(),
        ));
    }
    Ok(token)
}

fn kid_of(token: &str) -> String {
    // header is base64url JSON; decode just enough to read "kid" without another dependency.
    let h = token.split('.').next().unwrap_or_default();
    let bytes = b64url_decode(h);
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    v["kid"].as_str().unwrap_or_default().to_owned()
}

fn b64url_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    };
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter_map(val) {
        acc = (acc << 6) | u32::from(c);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

impl TokenProvider for KeyProvider {
    async fn token(&self) -> Result<String, TokenError> {
        let token = match &self.source {
            Source::Key(store) => {
                let issuer = store
                    .load()
                    .map_err(|e| TokenError(format!("issuer key store: {e}")))?;
                let now = unix_now();
                match &self.purpose {
                    Some(p) => issuer.mint_with_purpose(&self.req, p, self.ttl, now),
                    None => issuer.mint(&self.req, self.ttl, now),
                }
                .map_err(|e| TokenError(format!("mint: {e}")))?
            }
            Source::Cmd(cmd) => run_token_cmd(cmd, &self.req.relay_host_id, self.ttl).await?,
        };
        self.kids.lock().unwrap().push(kid_of(&token));
        Ok(token)
    }
}

// ---- the relay ----

pub struct Relay {
    child: Option<Child>,
    /// The port the relay listens on.
    pub port: u16,
    /// The origin hosts dial and the relay claims as `relayOrigin` (`PUBLIC_URL` = `CELL_URL`).
    pub origin: String,
    issuer_origin: String,
    data: tempfile::TempDir,
    log: PathBuf,
}

/// A port that was free a moment ago. The relay derives its public origin (the transcript's
/// `relayOrigin`) from its port, so it cannot bind port 0: the port must be chosen first.
/// The race with other processes is closed by [`Relay::spawn`], which only reports success when
/// *this* child logged `listening on <origin>` and is still alive (a squatter makes the child
/// exit with EADDRINUSE), and by the retry in [`Relay::start`].
pub async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    l.local_addr().unwrap().port()
}

impl Relay {
    /// Starts the relay trusting `issuer_origin`. `public_port` differs from the listen port when
    /// a proxy sits in front. Only a lost port race ([`is_port_race`]) is retried, with a new
    /// port; every other start failure fails the test at once.
    pub async fn start(issuer_origin: &str, public_port: Option<u16>) -> Self {
        retry_start(5, is_port_race, |attempt| {
            let issuer_origin = issuer_origin.to_owned();
            async move {
                Self::start_once(&issuer_origin, public_port, |r| Box::pin(r.spawn()))
                    .await
                    .inspect_err(|e| eprintln!("relay start attempt {attempt} failed: {e}"))
            }
        })
        .await
    }

    /// One start attempt on a fresh free port, with its own data directory and log. A failed
    /// attempt's relay is dropped (its process group killed) before the error is returned.
    /// `spawn` is the step that starts the child on the relay's port (`Relay::spawn` in
    /// production); a test injects a failing one to prove its error comes back unchanged.
    pub async fn start_once(
        issuer_origin: &str,
        public_port: Option<u16>,
        spawn: SpawnStep,
    ) -> Result<Self, String> {
        let data = tempfile::tempdir().expect("tempdir");
        let log = data.path().join("relay.log");
        let port = free_port().await;
        let mut r = Self {
            child: None,
            port,
            origin: format!("http://127.0.0.1:{}", public_port.unwrap_or(port)),
            issuer_origin: issuer_origin.to_owned(),
            data,
            log,
        };
        spawn(&mut r).await?;
        Ok(r)
    }

    /// Spawns the relay on `self.port` in its own process group and waits until *this* child is
    /// listening and ready. `Err` means the start failed in a way a new port can fix.
    async fn spawn(&mut self) -> Result<(), String> {
        let before = std::fs::metadata(&self.log).map_or(0, |m| m.len() as usize);
        let logfile = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .expect("relay log");
        let mut cmd = Command::new("bash");
        cmd.arg(spike_dir().join("run-relay.sh"))
            .arg(self.data.path().join("data"))
            .env("PORT", self.port.to_string())
            .env("ORCA_RELAY_PUBLIC_URL", &self.origin)
            .env("ORCA_RELAY_CELL_URL", &self.origin)
            .env("SPIKE_ISSUER_ORIGIN", &self.issuer_origin)
            .stdin(Stdio::null())
            .stdout(Stdio::from(logfile.try_clone().expect("clone log")))
            .stderr(Stdio::from(logfile));
        self.child = Some(spawn_grouped(cmd).expect("spawn run-relay.sh"));
        let group = self.child.as_ref().and_then(Child::id);
        let deadline = tokio::time::Instant::now() + READY_WINDOW;
        let marker = format!("listening on {}", self.origin);
        loop {
            let status = self
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten());
            if let Some(status) = status {
                // The wrapper is gone, but the node process it started may not be: kill the
                // whole group before forgetting the child.
                if let Some(pid) = group {
                    kill_group(pid);
                }
                self.child = None;
                return Err(exited_early_error(status, &self.log_tail(20)));
            }
            // Identity: our own child announced this origin and is still alive, and the port
            // answers /ready. A foreign process on the port would have made our child exit.
            let ours = std::fs::read_to_string(&self.log)
                .is_ok_and(|s| s.get(before..).is_some_and(|new| new.contains(&marker)));
            if ours && http_status(self.port, "/ready").await == Some(200) {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                self.kill().await;
                return Err(format!(
                    "relay not ready in {} s; log tail:\n{}",
                    READY_WINDOW.as_secs(),
                    self.log_tail(40)
                ));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// SIGKILL of the whole process group: the relay process, anything it started, and every
    /// socket they hold are gone.
    pub async fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            if let Some(pid) = c.id() {
                kill_group(pid);
            }
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
    }

    /// Same port, origin and data directory (assignments persist, sessions do not). The port was
    /// held by the killed relay a moment ago, so a bind failure is retried on the same port.
    pub async fn restart(&mut self) {
        self.kill().await;
        let mut last = String::new();
        for _ in 0..3 {
            match self.spawn().await {
                Ok(()) => return,
                Err(e) => last = e,
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("relay restart failed: {last}");
    }

    pub fn log_tail(&self, lines: usize) -> String {
        let s = std::fs::read_to_string(&self.log).unwrap_or_default();
        let all: Vec<&str> = s.lines().collect();
        all[all.len().saturating_sub(lines)..].join("\n")
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(pid) = self.child.as_ref().and_then(Child::id) {
            kill_group(pid);
        }
    }
}

/// Minimal HTTP/1.1 GET returning the status code.
pub async fn http_status(port: u16, path: &str) -> Option<u16> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .ok()?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut buf))
        .await
        .ok()?
        .ok()?;
    let head = String::from_utf8_lossy(&buf);
    head.split_whitespace().nth(1)?.parse().ok()
}

// ---- network-drop proxy ----

/// Forwards TCP to the relay; `sever` drops every open connection without a close frame while the
/// relay process keeps running.
pub struct Proxy {
    pub port: u16,
    live: Arc<Mutex<CancellationToken>>,
    accept: JoinHandle<()>,
}

impl Proxy {
    pub async fn bind() -> (TcpListener, u16) {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let p = l.local_addr().unwrap().port();
        (l, p)
    }

    pub fn run(listener: TcpListener, target_port: u16) -> Self {
        Self::run_to(listener, format!("127.0.0.1:{target_port}"))
    }

    /// Binds `bind` (retrying briefly: the previous test's proxy may still be closing) for external
    /// mode, where the proxy sits between the suite and the deployed relay.
    pub async fn bind_to(bind: &str, upstream: &str) -> Self {
        let mut last = String::new();
        for _ in 0..40 {
            match TcpListener::bind(bind).await {
                Ok(l) => return Self::run_to(l, upstream.to_owned()),
                Err(e) => last = e.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("cannot bind RELAY_IT_PROXY_BIND {bind}: {last}");
    }

    pub fn run_to(listener: TcpListener, target: String) -> Self {
        let port = listener.local_addr().unwrap().port();
        let live = Arc::new(Mutex::new(CancellationToken::new()));
        let l2 = Arc::clone(&live);
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let token = l2.lock().unwrap().clone();
                let target = target.clone();
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(target.as_str()).await else {
                        return;
                    };
                    tokio::select! {
                        () = token.cancelled() => {}
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                    }
                });
            }
        });
        Self { port, live, accept }
    }

    pub fn sever(&self) {
        let mut g = self.live.lock().unwrap();
        g.cancel();
        *g = CancellationToken::new();
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.live.lock().unwrap().cancel();
        self.accept.abort();
    }
}

// ---- host runner ----

pub struct Host {
    pub rx: mpsc::Receiver<HostEvent>,
    pub cancel: CancellationToken,
    pub task: JoinHandle<Result<(), RelayError>>,
}

pub fn host_config(director: &str) -> HostConfig {
    let mut cfg = HostConfig::new(director);
    cfg.control.transport = transport();
    cfg.backoff = gentle_remote_relay::BackoffConfig {
        base: Duration::from_millis(500),
        cap: Duration::from_secs(5),
        // The host must still be retrying when a restarted relay finishes its readiness window:
        // reconnects are unbounded, and an assign that is throttled retries for
        // `max_attempts` x `cap` (60 x 5 s) before the supervisor backs off again.
        max_attempts: 60,
    };
    cfg
}

pub fn spawn_host(
    cfg: HostConfig,
    identity: &Arc<HostIdentity>,
    provider: &Arc<KeyProvider>,
) -> Host {
    let (tx, rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_host(
        cfg,
        Arc::clone(identity),
        Arc::clone(provider),
        tx,
        cancel.clone(),
    ));
    Host { rx, cancel, task }
}

impl Host {
    /// Next event matching `pred`, or panics after `secs`. Other events are returned in `skipped`.
    pub async fn until(
        &mut self,
        secs: u64,
        what: &str,
        mut pred: impl FnMut(&HostEvent) -> bool,
    ) -> HostEvent {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.rx.recv()).await {
                Ok(Some(ev)) if pred(&ev) => return ev,
                Ok(Some(_)) => {}
                Ok(None) => panic!("host stopped while waiting for: {what}"),
                Err(_) => panic!("timed out after {secs} s waiting for: {what}"),
            }
        }
    }

    pub async fn active(&mut self, secs: u64) -> HostEvent {
        self.until(secs, "Active", |e| matches!(e, HostEvent::Active { .. }))
            .await
    }

    /// Cancels and waits for a clean return.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        let r = tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("run_host returns after cancellation")
            .expect("run_host task");
        assert!(r.is_ok(), "clean shutdown returns Ok: {r:?}");
        while self.rx.try_recv().is_ok() {}
    }
}

/// Transport policy of the host client: plain loopback http is allowed except against a remote
/// target, which is dialled over real TLS exactly like production.
pub fn transport() -> TransportPolicy {
    TransportPolicy {
        allow_insecure_loopback: target().is_none_or(|t| t.mode != Mode::Remote),
        ..TransportPolicy::default()
    }
}

/// The native relay + our issuer and a host identity (also used by `crates/host` tests).
pub struct Fixture {
    pub issuer: IssuerServer,
    pub relay: Relay,
    pub identity: Arc<HostIdentity>,
}

impl Fixture {
    pub async fn start() -> Self {
        let issuer = IssuerServer::start().await;
        let relay = Relay::start(&issuer.origin, None).await;
        Self {
            issuer,
            relay,
            identity: Arc::new(HostIdentity::generate()),
        }
    }

    pub fn provider(&self, ttl: u64) -> Arc<KeyProvider> {
        KeyProvider::new(&self.issuer.store, &self.identity, ttl)
    }

    pub fn spawn(&self, provider: &Arc<KeyProvider>) -> Host {
        spawn_host(host_config(&self.relay.origin), &self.identity, provider)
    }
}

/// A host identity plus its relay and token source: the native relay + our issuer, or the
/// external deployment (`RELAY_IT_TARGET`). The relay-it tests use this; the `Fixture` above stays
/// native-only.
pub struct Rig {
    pub issuer: Option<IssuerServer>,
    pub relay: Option<Relay>,
    pub identity: Arc<HostIdentity>,
    /// The origin hosts dial (the proxy's port when a proxy fronts the relay).
    pub origin: String,
    pub proxy: Option<Proxy>,
}

impl Rig {
    pub async fn start() -> Self {
        Self::boot(false).await
    }

    /// A fixture with a TCP proxy in the path whose connections `sever` drops.
    pub async fn start_with_proxy() -> Self {
        Self::boot(true).await
    }

    async fn boot(want_proxy: bool) -> Self {
        let identity = Arc::new(HostIdentity::generate());
        if let Some(ext) = target() {
            let proxy = match &ext.proxy {
                Some((bind, upstream)) => Some(Proxy::bind_to(bind, upstream).await),
                None => None,
            };
            assert!(
                proxy.is_some() || !want_proxy,
                "this test needs RELAY_IT_PROXY_BIND and RELAY_IT_PROXY_UPSTREAM"
            );
            return Self {
                issuer: None,
                relay: None,
                identity,
                origin: ext.origin.clone(),
                proxy,
            };
        }
        let issuer = IssuerServer::start().await;
        if want_proxy {
            let (listener, public_port) = Proxy::bind().await;
            let relay = Relay::start(&issuer.origin, Some(public_port)).await;
            let proxy = Proxy::run(listener, relay.port);
            Self {
                origin: relay.origin.clone(),
                issuer: Some(issuer),
                relay: Some(relay),
                identity,
                proxy: Some(proxy),
            }
        } else {
            let relay = Relay::start(&issuer.origin, None).await;
            Self {
                origin: relay.origin.clone(),
                issuer: Some(issuer),
                relay: Some(relay),
                identity,
                proxy: None,
            }
        }
    }

    pub fn source(&self) -> Source {
        match target() {
            Some(ext) => Source::Cmd(ext.token_cmd.clone()),
            None => Source::Key(self.issuer.as_ref().expect("native issuer").store.clone()),
        }
    }

    /// Direct access to the issuer key file: native always, external only when the operator
    /// supplied `RELAY_IT_ISSUER_KEY_FILE`.
    pub async fn keystore(&self) -> Option<KeyStore> {
        match target() {
            Some(ext) => {
                let path = ext.key_file.clone()?;
                if let Some(cmd) = &ext.key_cmd {
                    // The issuer's key file changes during the run (rotation): re-copy it.
                    refresh_key_file(cmd, &path, CMD_LIMIT)
                        .await
                        .unwrap_or_else(|e| panic!("{e}"));
                }
                Some(KeyStore::new(path))
            }
            None => self.issuer.as_ref().map(|i| i.store.clone()),
        }
    }

    pub fn provider(&self, ttl: u64) -> Arc<KeyProvider> {
        KeyProvider::from_source(&self.source(), &self.identity, ttl)
    }

    pub fn provider_for(&self, host: &HostIdentity, ttl: u64) -> Arc<KeyProvider> {
        KeyProvider::from_source(&self.source(), host, ttl)
    }

    pub fn spawn(&self, provider: &Arc<KeyProvider>) -> Host {
        spawn_host(host_config(&self.origin), &self.identity, provider)
    }

    /// Status of `GET /ready` on the relay.
    pub async fn ready(&self) -> Option<u16> {
        match &self.relay {
            Some(r) => http_status(r.port, "/ready").await,
            None => gentle_remote_relay::http_client()
                .get(format!("{}/ready", self.origin))
                .send()
                .await
                .ok()
                .map(|r| r.status().as_u16()),
        }
    }

    /// The relay's log, or an explicit note when an external target has no log command.
    pub async fn log(&self) -> String {
        match (&self.relay, target()) {
            (Some(r), _) => r.log(),
            (None, Some(ext)) => match ext.log_cmd.as_deref() {
                None => "(no RELAY_IT_RELAY_LOG_CMD: relay log not available)".into(),
                Some(c) => run_sh("RELAY_IT_RELAY_LOG_CMD", c, &[], CMD_LIMIT)
                    .await
                    .unwrap_or_else(|e| format!("({e})")),
            },
            (None, None) => String::new(),
        }
    }

    pub async fn log_tail(&self, lines: usize) -> String {
        let s = self.log().await;
        let all: Vec<&str> = s.lines().collect();
        all[all.len().saturating_sub(lines)..].join("\n")
    }

    pub fn sever(&self) {
        self.proxy.as_ref().expect("proxy fixture").sever();
    }

    /// External: kill and start the relay through `RELAY_IT_RESTART_CMD` (returns once ready).
    pub async fn restart_external(&self) {
        let cmd = target()
            .and_then(|t| t.restart_cmd.clone())
            .expect("RELAY_IT_RESTART_CMD");
        run_sh("RELAY_IT_RESTART_CMD", &cmd, &[], RESTART_CMD_LIMIT)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    }

    /// Publishes a new issuer key that signs after `delay_secs` and returns its `kid`.
    pub async fn rotate(&self, delay_secs: u64) -> String {
        if let Some(issuer) = &self.issuer {
            return issuer
                .store
                .rotate(unix_now(), delay_secs)
                .expect("rotate")
                .kid;
        }
        let cmd = target()
            .and_then(|t| t.rotate_cmd.clone())
            .expect("RELAY_IT_ROTATE_CMD");
        let delay = delay_secs.to_string();
        let out = run_sh(
            "RELAY_IT_ROTATE_CMD",
            &cmd,
            &[("RELAY_IT_ACTIVATE_DELAY", delay.as_str())],
            CMD_LIMIT,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        parse_rotated_kid(&out).unwrap_or_else(|| panic!("no `rotated kid=<kid>` in: {out}"))
    }
}

/// The `kid` from the issuer CLI's `rotated kid=<kid> active_from=<t>` line.
pub fn parse_rotated_kid(out: &str) -> Option<String> {
    let rest = out.split("rotated kid=").nth(1)?;
    let kid = rest.split_whitespace().next()?;
    (!kid.is_empty()).then(|| kid.to_owned())
}

/// Rewrites `path` (mode 0600, like the issuer's own key file) with the command's output.
pub async fn refresh_key_file(
    cmd: &str,
    path: &std::path::Path,
    limit: Duration,
) -> Result<(), String> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let key = run_sh("RELAY_IT_KEY_CMD", cmd, &[], limit).await?;
    if key.trim().is_empty() {
        return Err("RELAY_IT_KEY_CMD printed an empty key file".into());
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.write_all(key.as_bytes()).map_err(|e| e.to_string())
}

/// The relay's log tags a host by `sha256(relayHostId)[..12]` (hex), not by its id: see
/// `relayHostLogDigest` in the relay (`host=<digest>` on every `control closed` line).
pub async fn host_log_digest(host_id: &str) -> String {
    let out = run_sh(
        "sha256 of the host id",
        r#"printf %s "$RELAY_IT_ID" | { shasum -a 256 2>/dev/null || sha256sum; }"#,
        &[("RELAY_IT_ID", host_id)],
        CMD_LIMIT,
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    out.chars().take(12).collect()
}

/// Whether `log` has the relay's clean-close line (`code=1000 reason="host shutdown"`) for the
/// host with this log digest, so another host's close does not count.
pub fn shutdown_logged(log: &str, digest: &str) -> bool {
    let tag = format!("control closed host={digest} ");
    log.lines()
        .any(|l| l.contains(&tag) && l.contains("code=1000 reason=\"host shutdown\""))
}

// ---- external target (RELAY_IT_TARGET=compose|remote) ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The deploy bundle's compose stack, brought up locally by `scripts/run-compose.sh`.
    Compose,
    /// A real public origin over TLS, operated by someone else.
    Remote,
}

/// An already running relay + issuer the suite dials instead of the native relay. Every input is
/// an environment variable; see README.md.
#[derive(Debug, Clone)]
pub struct External {
    pub mode: Mode,
    pub origin: String,
    pub token_cmd: String,
    pub key_file: Option<PathBuf>,
    /// Prints the issuer's current key file; re-run on every key-store access to refresh
    /// `key_file` (needed when the key changes during the run).
    pub key_cmd: Option<String>,
    pub restart_cmd: Option<String>,
    pub rotate_cmd: Option<String>,
    pub log_cmd: Option<String>,
    /// `(bind, upstream)` of the client-side TCP proxy used for the network-drop test.
    pub proxy: Option<(String, String)>,
}

impl External {
    /// `Ok(None)` when `RELAY_IT_TARGET` is unset (native mode). A set target must be exactly
    /// `compose` or `remote` and carry its required inputs, otherwise this is an error.
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let Some(raw) = get("RELAY_IT_TARGET") else {
            return Ok(None);
        };
        let mode = match raw.as_str() {
            "compose" => Mode::Compose,
            "remote" => Mode::Remote,
            other => {
                return Err(format!(
                    "RELAY_IT_TARGET={other:?} is not `compose` or `remote`"
                ));
            }
        };
        let var = |k: &str| get(k).filter(|v| !v.trim().is_empty());
        let (origin, token_cmd) = (var("RELAY_IT_ORIGIN"), var("RELAY_IT_TOKEN_CMD"));
        let mut missing = Vec::new();
        if origin.is_none() {
            missing.push("RELAY_IT_ORIGIN");
        }
        if token_cmd.is_none() {
            missing.push("RELAY_IT_TOKEN_CMD");
        }
        let (Some(origin), Some(token_cmd)) = (origin, token_cmd) else {
            return Err(format!(
                "RELAY_IT_TARGET={raw} is missing required input: {}",
                missing.join(", ")
            ));
        };
        let loopback_http =
            origin.starts_with("http://127.0.0.1:") || origin.starts_with("http://localhost:");
        let ok = origin.starts_with("https://") || (mode == Mode::Compose && loopback_http);
        if !ok || origin.ends_with('/') || origin.contains(char::is_whitespace) {
            return Err(format!(
                "RELAY_IT_ORIGIN must be an https:// origin without a trailing slash \
                 (compose mode also accepts http://127.0.0.1:<port>), got {origin:?}"
            ));
        }
        let proxy = match (var("RELAY_IT_PROXY_BIND"), var("RELAY_IT_PROXY_UPSTREAM")) {
            (Some(b), Some(u)) => Some((b, u)),
            (None, None) => None,
            _ => {
                return Err("RELAY_IT_PROXY_BIND and RELAY_IT_PROXY_UPSTREAM go together".into());
            }
        };
        Ok(Some(Self {
            mode,
            origin,
            token_cmd,
            key_file: var("RELAY_IT_ISSUER_KEY_FILE").map(PathBuf::from),
            key_cmd: var("RELAY_IT_KEY_CMD"),
            restart_cmd: var("RELAY_IT_RESTART_CMD"),
            rotate_cmd: var("RELAY_IT_ROTATE_CMD"),
            log_cmd: var("RELAY_IT_RELAY_LOG_CMD"),
            proxy,
        }))
    }
}

/// The external target, or `None` for the native relay. Panics (failing the test) when
/// `RELAY_IT_TARGET` is set but wrong or incomplete.
pub fn target() -> Option<&'static External> {
    static T: OnceLock<Option<External>> = OnceLock::new();
    T.get_or_init(|| {
        External::from_vars(|k| std::env::var(k).ok()).unwrap_or_else(|e| panic!("{e}"))
    })
    .as_ref()
}

/// What a test needs beyond dialling the relay.
#[derive(Debug, Clone, Copy)]
pub enum Need {
    Restart,
    Rotate,
    KeyFile,
    Proxy,
}

impl Need {
    fn why(self) -> &'static str {
        match self {
            Self::Restart => "needs control of the relay process (RELAY_IT_RESTART_CMD)",
            Self::Rotate => "needs to rotate the issuer key (RELAY_IT_ROTATE_CMD)",
            Self::KeyFile => {
                "needs the issuer key file to sign a wrong-purpose token (RELAY_IT_ISSUER_KEY_FILE)"
            }
            Self::Proxy => {
                "needs a client-side proxy in front of the relay (RELAY_IT_PROXY_BIND/_UPSTREAM)"
            }
        }
    }
}

/// Logs a visible skip (stderr, plus `RELAY_IT_SKIP_LOG` when set) and returns true when an
/// external target cannot provide `need`. Native mode never skips. A skipped test returns early,
/// so the log line is the record that it did not run.
pub fn unsupported(test: &str, need: Need) -> bool {
    let Some(ext) = target() else {
        return false;
    };
    let have = match need {
        Need::Restart => ext.restart_cmd.is_some(),
        Need::Rotate => ext.rotate_cmd.is_some(),
        Need::KeyFile => ext.key_file.is_some(),
        Need::Proxy => ext.proxy.is_some(),
    };
    if have {
        return false;
    }
    note_skip(test, ext.mode, need.why());
    true
}

/// Records a skipped test or a skipped assertion inside a test.
pub fn note_skip(test: &str, mode: Mode, why: &str) {
    let line = format!("SKIPPED {test} (RELAY_IT_TARGET={mode:?}): {why}");
    eprintln!("{line}");
    if let Some(path) = std::env::var_os("RELAY_IT_SKIP_LOG") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

// ---- harness policies and helpers (also covered by hermetic tests in relay_it.rs) ----

/// How long the relay may take to become ready (cold node + tsx start); host retry budgets and
/// waits that span a relay restart are derived from this.
pub const READY_WINDOW: Duration = Duration::from_secs(120);

fn truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1" | "true"))
}

/// Whether a missing prerequisite may skip a test. Default: no (a run that was explicitly asked
/// for must not pass without testing anything). `RELAY_IT_ALLOW_SKIP` = "1"/"true" allows it;
/// `RELAY_IT_REQUIRE` = "1"/"true" is strict and wins.
pub fn skip_allowed(allow_skip: Option<&str>, require: Option<&str>) -> bool {
    !truthy(require) && truthy(allow_skip)
}

/// The injectable spawn step of [`Relay::start_once`].
pub type SpawnStep = for<'a> fn(
    &'a mut Relay,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<(), String>> + 'a>,
>;

/// Start of the error for a relay child that exited before it was ready.
const EXITED_EARLY: &str = "relay exited early";

/// The error for a relay child that exited before it was ready. `start_once` and `retry_start`
/// pass it through unchanged, so [`is_port_race`] sees exactly this text.
pub fn exited_early_error(status: impl std::fmt::Display, log_tail: &str) -> String {
    format!("{EXITED_EARLY} ({status}); log tail:\n{log_tail}")
}

/// The retry decision for a failed relay start: only a lost port race, i.e. the child exited early
/// and its log tail says it could not bind (EADDRINUSE / "address already in use"). A readiness
/// timeout is never a race, even when its log contains the phrase (the relay was alive and our own
/// bind may be the one in the log). Any other failure is not fixed by a new port.
pub fn is_port_race(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    e.starts_with(EXITED_EARLY)
        && (e.contains("eaddrinuse") || e.contains("address already in use"))
}

/// Runs `f(attempt)` until it succeeds, at most `attempts` times, retrying only errors for which
/// `retryable` is true. Panics at once with a non-retryable error, or with the last error when
/// the budget is used up.
pub async fn retry_start<T, F, Fut>(attempts: u32, retryable: fn(&str) -> bool, mut f: F) -> T
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let mut last = String::new();
    for attempt in 0..attempts {
        match f(attempt).await {
            Ok(v) => return v,
            Err(e) if retryable(&e) => last = e,
            Err(e) => panic!("start failed on attempt {attempt}, not a retryable error: {e}"),
        }
    }
    panic!("gave up after {attempts} attempts: {last}");
}

/// Spawns `cmd` as the leader of its own process group, killed on drop.
pub fn spawn_grouped(mut cmd: Command) -> std::io::Result<Child> {
    cmd.process_group(0).kill_on_drop(true).spawn()
}

/// SIGKILLs the whole process group led by `pid` (the relay's node and anything it started).
pub fn kill_group(pid: u32) {
    let _ = std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .stderr(Stdio::null())
        .status();
}

pub fn pid_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Bounds one wait on the phone leg or the data leg: a stuck relay fails the test with a message
/// instead of hanging it.
pub async fn within<T>(secs: u64, what: &str, f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(secs), f)
        .await
        .unwrap_or_else(|_| panic!("timed out after {secs} s: {what}"))
}
