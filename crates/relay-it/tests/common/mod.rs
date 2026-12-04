//! Harness: our issuer (JWKS on loopback), the unmodified pinned relay run natively, a TCP proxy
//! for network-drop tests and a host runner. Read-only use of `spikes/01-relay-identity`: the
//! relay is started by that directory's `run-relay.sh` on its already prepared `work/` copy of the
//! pinned `spikes/.upstream/orca` source; nothing under `spikes/` is written.
#![allow(dead_code)]
use std::{
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex},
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

/// Returns early from the test with a clear message when the environment is not prepared.
/// Set `RELAY_IT_REQUIRE=1` to turn the skip into a failure (CI).
#[macro_export]
macro_rules! require_env {
    () => {
        if let Some(why) = $crate::common::missing_prerequisite() {
            if std::env::var_os("RELAY_IT_REQUIRE").is_some() {
                panic!("relay integration prerequisites missing: {why}");
            }
            eprintln!("SKIPPED relay integration test: {why}");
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

/// Mints tokens from the issuer key file on every call (so rotations are picked up) and records
/// the `kid` of each token.
pub struct KeyProvider {
    store: KeyStore,
    req: MintRequest,
    pub ttl: u64,
    purpose: Option<String>,
    pub kids: Mutex<Vec<String>>,
}

impl KeyProvider {
    pub fn new(store: &KeyStore, host: &HostIdentity, ttl: u64) -> Arc<Self> {
        Self::build(store, host, ttl, None)
    }

    fn build(
        store: &KeyStore,
        host: &HostIdentity,
        ttl: u64,
        purpose: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store: store.clone(),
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
        Self::build(store, host, ttl, Some(purpose.to_owned()))
    }

    pub fn minted(&self) -> Vec<String> {
        self.kids.lock().unwrap().clone()
    }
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
        let issuer = self
            .store
            .load()
            .map_err(|e| TokenError(format!("issuer key store: {e}")))?;
        let now = unix_now();
        let token = match &self.purpose {
            Some(p) => issuer.mint_with_purpose(&self.req, p, self.ttl, now),
            None => issuer.mint(&self.req, self.ttl, now),
        }
        .map_err(|e| TokenError(format!("mint: {e}")))?;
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

pub async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    l.local_addr().unwrap().port()
}

impl Relay {
    /// Starts the relay trusting `issuer_origin`. `public_port` differs from the listen port when
    /// a proxy sits in front.
    pub async fn start(issuer_origin: &str, public_port: Option<u16>) -> Self {
        let port = free_port().await;
        let origin = format!("http://127.0.0.1:{}", public_port.unwrap_or(port));
        let data = tempfile::tempdir().expect("tempdir");
        let log = data.path().join("relay.log");
        let mut r = Self {
            child: None,
            port,
            origin,
            issuer_origin: issuer_origin.to_owned(),
            data,
            log,
        };
        r.spawn().await;
        r
    }

    async fn spawn(&mut self) {
        let logfile = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .expect("relay log");
        let child = Command::new("bash")
            .arg(spike_dir().join("run-relay.sh"))
            .arg(self.data.path().join("data"))
            .env("PORT", self.port.to_string())
            .env("ORCA_RELAY_PUBLIC_URL", &self.origin)
            .env("ORCA_RELAY_CELL_URL", &self.origin)
            .env("SPIKE_ISSUER_ORIGIN", &self.issuer_origin)
            .stdin(Stdio::null())
            .stdout(Stdio::from(logfile.try_clone().expect("clone log")))
            .stderr(Stdio::from(logfile))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn run-relay.sh");
        self.child = Some(child);
        self.wait_ready().await;
    }

    async fn wait_ready(&mut self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(c) = self.child.as_mut()
                && let Ok(Some(status)) = c.try_wait()
            {
                panic!(
                    "relay exited early ({status}); log tail:\n{}",
                    self.log_tail(40)
                );
            }
            if http_status(self.port, "/ready").await == Some(200) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "relay not ready in 120 s; log tail:\n{}",
                self.log_tail(40)
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// SIGKILL: the relay process and every socket it holds are gone.
    pub async fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
    }

    /// Same port, origin and data directory (assignments persist, sessions do not).
    pub async fn restart(&mut self) {
        self.kill().await;
        self.spawn().await;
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
        let port = listener.local_addr().unwrap().port();
        let live = Arc::new(Mutex::new(CancellationToken::new()));
        let l2 = Arc::clone(&live);
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let token = l2.lock().unwrap().clone();
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", target_port)).await
                    else {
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
    cfg.control.transport = TransportPolicy {
        allow_insecure_loopback: true,
        ..TransportPolicy::default()
    };
    cfg.backoff = gentle_remote_relay::BackoffConfig {
        base: Duration::from_millis(500),
        cap: Duration::from_secs(5),
        max_attempts: 10,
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

/// A host identity plus its issuer-minted token provider.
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
