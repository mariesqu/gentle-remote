//! `POST /v1/issuer/mint` over a real socket: success, every refusal, limits, and the off switch.
use std::{
    os::unix::fs::OpenOptionsExt,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_issuer::{
    KeyStore, MintRequest,
    mint_auth::{
        BUSY_LOG, CACHE_FULL_LOG, Clocks, GLOBAL_REFILL_SECS, HOST_REFILL_SECS,
        MAX_IN_FLIGHT_MINTS, MintGate, NonceCache, canonical_message, keyid_of,
    },
    serve, serve_with_mint,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::Value;

const ISSUER: &str = "https://auth.example.test";
type Headers = Vec<(&'static str, String)>;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn sec1(seed: u8) -> Vec<u8> {
    key(seed)
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec()
}

fn host_id(seed: u8) -> String {
    format!("host-id-seed-{seed:03}")
}

fn signed(seed: u8, ts: u64, nonce: u8, body: &[u8]) -> Headers {
    let keyid = keyid_of(&sec1(seed));
    let nonce = [nonce; 16];
    let sig: Signature = key(seed).sign(&canonical_message(&keyid, ts, &nonce, body));
    vec![
        ("x-gentle-key", keyid),
        ("x-gentle-timestamp", ts.to_string()),
        ("x-gentle-nonce", URL_SAFE_NO_PAD.encode(nonce)),
        (
            "x-gentle-signature",
            URL_SAFE_NO_PAD.encode(sig.normalize_s().to_bytes()),
        ),
    ]
}

/// Clocks that never move, so a bucket never refills during a test.
struct Frozen(u64);

impl Clocks for Frozen {
    fn wall(&self) -> u64 {
        self.0
    }
    fn mono(&self) -> u64 {
        0
    }
}

fn frozen_gate() -> MintGate<Frozen> {
    MintGate::with_clocks(Frozen(unix_now()))
}

fn set(h: &mut Headers, name: &str, value: String) {
    h.iter_mut().find(|(n, _)| *n == name).unwrap().1 = value;
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: KeyStore,
    base: String,
    logs: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fixture {
    async fn start() -> Self {
        Self::with_gate(MintGate::new()).await
    }

    async fn with_gate<C: Clocks + Send + 'static>(gate: MintGate<C>) -> Self {
        Self::with_limit(gate, MAX_IN_FLIGHT_MINTS).await
    }

    async fn with_limit<C: Clocks + Send + 'static>(
        gate: MintGate<C>,
        max: std::num::NonZeroUsize,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path().join("key.json"));
        store.generate(ISSUER, unix_now()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let logs = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&logs);
        let task = tokio::spawn(serve_with_mint(
            listener,
            store.path().to_path_buf(),
            std::future::pending(),
            gate,
            max,
            Some(Arc::new(move |l: &str| {
                sink.lock().unwrap().push(l.to_owned())
            })),
        ));
        Self {
            _dir: dir,
            store,
            base,
            logs,
            task,
        }
    }

    fn enrol(&self, seed: u8) -> String {
        let who = MintRequest {
            sub: "alice".into(),
            prof: "p1".into(),
            org: Some("org1".into()),
            relay_host_id: host_id(seed),
        };
        let pubkey = URL_SAFE_NO_PAD.encode(sec1(seed));
        self.store.enrol(&pubkey, &who, unix_now()).unwrap()
    }

    async fn post(&self, h: &Headers, body: Vec<u8>) -> reqwest::Response {
        let mut r = reqwest::Client::new()
            .post(format!("{}/v1/issuer/mint", self.base))
            .body(body);
        for (n, v) in h {
            r = r.header(*n, v);
        }
        r.send().await.unwrap()
    }

    /// Status of a request signed by `seed` with nonce byte `n`.
    async fn status(&self, seed: u8, n: u8) -> u16 {
        self.post(&signed(seed, unix_now(), n, b""), vec![])
            .await
            .status()
            .as_u16()
    }

    fn logs(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn a_signed_request_gets_a_token_for_exactly_the_enrolled_tuple() {
    let f = Fixture::start().await;
    f.enrol(1);
    let body = br#"{"sub":"mallory","prof":"x","relayHostId":"y"}"#.to_vec();
    let res = f.post(&signed(1, unix_now(), 1, &body), body).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["cache-control"], "no-store");
    let out: Value = res.json().await.unwrap();
    let token = out["token"].as_str().unwrap();
    let jwks: JwkSet = reqwest::get(format!("{}/jwks.json", f.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let kid = jsonwebtoken::decode_header(token).unwrap().kid.unwrap();
    let mut v = Validation::new(Algorithm::ES256);
    v.set_audience(&["orca-relay"]);
    v.set_issuer(&[ISSUER]);
    let claims = jsonwebtoken::decode::<Value>(
        token,
        &DecodingKey::from_jwk(jwks.find(&kid).unwrap()).unwrap(),
        &v,
    )
    .unwrap()
    .claims;
    assert_eq!(claims["sub"], "alice");
    assert_eq!(claims["prof"], "p1");
    assert_eq!(claims["org"], "org1");
    assert_eq!(claims["relayHostId"], host_id(1));
    assert_eq!(claims["purpose"], "host-control");
    assert_eq!(
        claims["exp"].as_u64().unwrap(),
        claims["iat"].as_u64().unwrap() + 300
    );
    assert_eq!(out["exp"], claims["exp"]);
    assert!(f.logs().is_empty());
}

#[tokio::test]
async fn every_authentication_failure_is_the_same_empty_401_and_logs_nothing() {
    let f = Fixture::start().await;
    f.enrol(1);
    let revoked = f.enrol(2);
    f.store.revoke(&revoked, unix_now()).unwrap();
    let now = unix_now();
    let mut bad_sig = signed(1, now, 3, b"");
    set(
        &mut bad_sig,
        "x-gentle-signature",
        signed(9, now, 3, b"")[3].1.clone(),
    );
    let mut cases: Vec<(&str, Headers, &[u8])> = vec![
        ("unknown key", signed(9, now, 1, b""), b""),
        ("revoked key", signed(2, now, 1, b""), b""),
        ("bad signature", bad_sig, b""),
        ("tampered body", signed(1, now, 4, b"a"), b"b"),
        ("stale timestamp", signed(1, now - 120, 5, b""), b""),
    ];
    for missing in 0..4 {
        let mut h = signed(1, now, 6 + missing as u8, b"");
        h.remove(missing);
        cases.push(("missing header", h, b""));
    }
    for (name, h, body) in cases {
        let res = f.post(&h, body.to_vec()).await;
        assert_eq!(res.status(), 401, "{name}");
        assert!(res.text().await.unwrap().is_empty(), "{name}");
    }
    let replay = signed(1, now, 20, b"");
    assert_eq!(f.post(&replay, vec![]).await.status(), 200);
    assert_eq!(f.post(&replay, vec![]).await.status(), 401, "replay");
    assert!(f.logs().is_empty());
}

#[tokio::test]
async fn a_revoke_applies_to_the_next_request_without_a_restart() {
    let f = Fixture::start().await;
    let id = f.enrol(1);
    assert_eq!(f.status(1, 1).await, 200);
    f.store.revoke(&id, unix_now()).unwrap();
    assert_eq!(f.status(1, 2).await, 401);
}

#[tokio::test]
async fn the_host_bucket_answers_429_with_its_refill_time_and_logs_nothing() {
    let f = Fixture::with_gate(frozen_gate()).await;
    f.enrol(1);
    for n in 0..6 {
        assert_eq!(f.status(1, n).await, 200);
    }
    let res = f.post(&signed(1, unix_now(), 6, b""), vec![]).await;
    assert_eq!(res.status(), 429);
    assert_eq!(res.headers()["retry-after"], HOST_REFILL_SECS.to_string());
    assert!(f.logs().is_empty());
}

#[tokio::test]
async fn the_global_bucket_answers_429_with_its_refill_time() {
    let f = Fixture::with_gate(frozen_gate()).await;
    for seed in 1..=11 {
        f.enrol(seed);
    }
    for seed in 1..=10 {
        for n in 0..6 {
            assert_eq!(f.status(seed, n).await, 200);
        }
    }
    let res = f.post(&signed(11, unix_now(), 0, b""), vec![]).await;
    assert_eq!(res.status(), 429);
    assert_eq!(res.headers()["retry-after"], GLOBAL_REFILL_SECS.to_string());
}

#[tokio::test]
async fn a_full_nonce_cache_answers_429_and_logs_one_throttled_static_line() {
    let f = Fixture::with_gate(MintGate::with_parts(
        Frozen(unix_now()),
        NonceCache::new(0, 32, 150),
    ))
    .await;
    let id = f.enrol(1);
    for n in 0..2 {
        let res = f.post(&signed(1, unix_now(), n, b""), vec![]).await;
        assert_eq!(res.status(), 429);
        assert_eq!(res.headers()["retry-after"], "30");
    }
    let logs = f.logs();
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert!(logs[0].ends_with(CACHE_FULL_LOG), "{logs:?}");
    assert!(!logs[0].contains(&id));
}

#[tokio::test]
async fn unusable_stored_data_is_a_static_500_with_a_log_line_that_names_no_key() {
    let f = Fixture::start().await;
    let path = format!("{}.enrol", f.store.path().display());
    let file = r#"{"version":2,"hosts":[{"keyid":"badkey","pubkey":"AAAA","sub":"a","prof":"p","relay_host_id":"host-id-seed-001","status":"active","created":1}]}"#;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map(|mut o| std::io::Write::write_all(&mut o, file.as_bytes()))
        .unwrap()
        .unwrap();
    let mut h = signed(1, unix_now(), 1, b"");
    set(&mut h, "x-gentle-key", "badkey".into());
    let res = f.post(&h, vec![]).await;
    assert_eq!(res.status(), 500);
    assert!(res.text().await.unwrap().is_empty());
    let logs = f.logs();
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert!(!logs[0].contains("badkey"));
}

/// Clocks whose first `wall()` call reports itself and then waits to be released: a mint stuck
/// inside the blocking pool.
struct Stalled {
    entered: std::sync::mpsc::Sender<()>,
    release: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl Clocks for Stalled {
    fn wall(&self) -> u64 {
        let _ = self.entered.send(());
        let (open, cv) = &*self.release;
        let mut open = open.lock().unwrap();
        while !*open {
            open = cv.wait(open).unwrap();
        }
        unix_now()
    }
    fn mono(&self) -> u64 {
        0
    }
}

#[tokio::test]
async fn mints_beyond_the_in_flight_bound_are_refused_at_once_with_a_429() {
    let (entered, seen) = std::sync::mpsc::channel();
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let gate = MintGate::with_clocks(Stalled {
        entered,
        release: Arc::clone(&release),
    });
    let f = Arc::new(Fixture::with_limit(gate, std::num::NonZeroUsize::MIN).await);
    f.enrol(1);
    let first = tokio::spawn({
        let f = Arc::clone(&f);
        async move { f.status(1, 1).await }
    });
    tokio::task::spawn_blocking(move || seen.recv_timeout(Duration::from_secs(5)).unwrap())
        .await
        .unwrap();
    // Even an unauthenticated request is refused without queueing behind the stalled one.
    let res = f.post(&signed(9, unix_now(), 2, b""), vec![]).await;
    assert_eq!(res.status(), 429);
    assert_eq!(res.headers()["retry-after"], "1");
    *release.0.lock().unwrap() = true;
    release.1.notify_all();
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(f.status(1, 3).await, 200, "the permit is returned");
    let logs = f.logs();
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert!(logs[0].ends_with(BUSY_LOG), "{logs:?}");
    assert_eq!(BUSY_LOG, "mint busy; refusing");
}

#[tokio::test]
async fn an_oversized_body_is_413() {
    let f = Fixture::start().await;
    f.enrol(1);
    let body = vec![0; 1025];
    let res = f.post(&signed(1, unix_now(), 1, &body), body).await;
    assert_eq!(res.status(), 413);
}

#[tokio::test]
async fn minting_is_off_by_default_and_jwks_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let store = KeyStore::new(dir.path().join("key.json"));
    store.generate(ISSUER, unix_now()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(serve(
        listener,
        store.path().to_path_buf(),
        std::future::pending(),
    ));
    let res = reqwest::Client::new()
        .post(format!("{base}/v1/issuer/mint"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);
    let jwks = reqwest::get(format!("{base}/jwks.json")).await.unwrap();
    assert_eq!(jwks.status(), 200);
    task.abort();
}

#[tokio::test]
async fn serving_with_minting_refuses_an_insecure_enrolment_file_at_boot() {
    let dir = tempfile::tempdir().unwrap();
    let store = KeyStore::new(dir.path().join("key.json"));
    store.generate(ISSUER, unix_now()).unwrap();
    let path = format!("{}.enrol", store.path().display());
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&path)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        serve_with_mint(
            listener,
            store.path().to_path_buf(),
            std::future::pending(),
            MintGate::new(),
            MAX_IN_FLIGHT_MINTS,
            None,
        ),
    )
    .await
    .expect("returns at boot");
    assert!(out.is_err());
    // The binary refuses the same way, from the flag and from the environment.
    for (args, env) in [
        (
            vec!["serve", "--mint-enabled", "--bind", "127.0.0.1:0"],
            "false",
        ),
        (vec!["serve", "--bind", "127.0.0.1:0"], "true"),
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_gentle-remote-issuer"))
            .arg("--key-file")
            .arg(store.path())
            .args(args)
            .env("ISSUER_MINT_ENABLED", env)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("mode 644"), "{err}");
    }
}
