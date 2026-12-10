//! `HttpTokens`: a [`TokenProvider`] that fetches the host's own relay passes from the issuer
//! (ADR-0025).
//!
//! Each request is signed with the host's [`MintKey`] (see `docs/PROTOCOL.md`, "Relay pass
//! minting"): the issuer mints only for the identity enrolled for that key, so the request
//! names none. The pass is cached and fetched again [`REFRESH_MARGIN_SECS`] before it expires.
//! A failed refresh falls back to the pass in hand while it is still valid, and says so once;
//! with nothing to fall back on a call makes up to [`MAX_ATTEMPTS`] requests. A pass, a key and
//! a response body are never logged or put in an error.
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_relay::{TokenError, TokenIdentity, TokenProvider, http_client};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::mint_key::MintKey;

/// First field of the signed message; separates this protocol from any other use of the key.
const DOMAIN: &str = "gentle-remote/v1/mint";
const METHOD: &str = "POST";

/// The mint route on the relay origin.
pub const PATH: &str = "/v1/issuer/mint";
/// Fetch a fresh pass once less than this is left. The relay refreshes a control session
/// 60 to 120 s before its token expires, and wants a new token then, so a cached token must
/// never be handed out inside that window.
pub const REFRESH_MARGIN_SECS: u64 = 150;
/// Requests per `token()` call when there is no usable pass to fall back on.
pub const MAX_ATTEMPTS: u32 = 3;
/// What the operator reads on a 401. The issuer says nothing more, on purpose: an unknown key,
/// a revoked one, a stale timestamp and a replay all look the same.
pub const UNAUTHORIZED: &str = "this Mac is not enrolled on the relay or was revoked (or its clock is more than a minute off); enrol its mint credential with gentle-remote-issuer enrol";
/// The most of an answer that is read.
pub const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);
const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(5);
const UNUSABLE: &str = "the relay answered a pass request with an unusable body";
const UNREACHABLE: &str = "could not reach the relay to fetch a pass";

/// Where the operator hears of a failure the provider recovered from.
pub type Notice = Arc<dyn Fn(&str) + Send + Sync>;
type NowFn = Arc<dyn Fn() -> u64 + Send + Sync>;
type Sleep = Pin<Box<dyn Future<Output = ()> + Send>>;
type SleepFn = Arc<dyn Fn(Duration) -> Sleep + Send + Sync>;

/// The clock and the sleeper, replaceable in tests.
#[derive(Clone)]
struct Env {
    now: NowFn,
    sleep: SleepFn,
}

/// The bytes the host signs; see `docs/PROTOCOL.md` "Relay pass minting".
/// Each field is a `u32` big-endian length then its bytes, in order: domain, method, path,
/// key id, timestamp (ASCII decimal), nonce, `SHA-256(body)`.
pub fn canonical_message(keyid: &str, timestamp: u64, nonce: &[u8], body: &[u8]) -> Vec<u8> {
    let timestamp = timestamp.to_string();
    let digest = Sha256::digest(body);
    let fields: [&[u8]; 7] = [
        DOMAIN.as_bytes(),
        METHOD.as_bytes(),
        PATH.as_bytes(),
        keyid.as_bytes(),
        timestamp.as_bytes(),
        nonce,
        &digest,
    ];
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// The four request headers of a signed mint request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub keyid: String,
    pub timestamp: String,
    pub nonce: String,
    pub signature: String,
}

/// Signs a request with an empty body.
pub fn sign_request(key: &MintKey, timestamp: u64, nonce: &[u8]) -> SignedRequest {
    let keyid = key.keyid();
    let signature = key.sign(&canonical_message(&keyid, timestamp, nonce, b""));
    SignedRequest {
        keyid,
        timestamp: timestamp.to_string(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        signature: URL_SAFE_NO_PAD.encode(signature),
    }
}

fn check_origin(origin: &str) -> Result<(), &'static str> {
    if url::Url::parse(origin)
        .is_ok_and(|url| url.scheme() == "https" && url.origin().ascii_serialization() == origin)
    {
        return Ok(());
    }
    Err("relay origin must be a canonical HTTPS origin")
}

/// A pass in hand and when it stops working (Unix seconds).
struct Cached {
    token: Zeroizing<String>,
    exp: u64,
}

#[derive(Default)]
struct State {
    cached: Option<Cached>,
    /// Who the first pass was for; a later pass for anyone else is refused.
    identity: Option<TokenIdentity>,
    /// While a pass still works, no refresh is tried before this (the relay said to wait).
    not_before: u64,
    /// The last failure told to the operator, so a repeat is not.
    last_notice: Option<String>,
}

/// Why one request failed, and whether another may help.
struct Failure {
    error: TokenError,
    /// Wait this long, then try again; `None` means trying again cannot help.
    wait: Option<Duration>,
    limited: bool,
}

impl Failure {
    fn fatal(message: impl Into<String>) -> Self {
        Self {
            error: TokenError(message.into()),
            wait: None,
            limited: false,
        }
    }

    fn retry(message: impl Into<String>, wait: Duration) -> Self {
        Self {
            wait: Some(wait),
            ..Self::fatal(message)
        }
    }

    fn limited(wait: Duration) -> Self {
        Self {
            limited: true,
            ..Self::retry(
                "the relay is rate limiting pass requests; try again shortly",
                wait,
            )
        }
    }
}

/// 1 s, then 2 s: the wait after the `attempt`-th failed request (counting from 1).
fn backoff(attempt: u32) -> Duration {
    Duration::from_secs(1 << attempt.saturating_sub(1).min(4))
}

fn retry_after(res: &reqwest::Response) -> Option<Duration> {
    let secs = res
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER))
}

#[derive(Deserialize)]
struct Minted {
    token: String,
    exp: u64,
}

pub struct HttpTokens {
    http: reqwest::Client,
    url: String,
    key: MintKey,
    notice: Notice,
    env: Env,
    state: Mutex<State>,
}

impl HttpTokens {
    /// `origin` is the relay's canonical HTTPS origin. `notice` hears of a failed refresh that
    /// the pass in hand covered for.
    pub fn new(origin: &str, key: MintKey, notice: Notice) -> Result<Self, &'static str> {
        check_origin(origin)?;
        let env = Env {
            now: Arc::new(now_secs),
            sleep: Arc::new(|wait| Box::pin(tokio::time::sleep(wait))),
        };
        Ok(Self::build(origin, key, notice, env))
    }

    /// Any base URL (a plain-HTTP fake server), and a clock and sleeper the test drives.
    #[cfg(test)]
    fn with_env(base: &str, key: MintKey, notice: Notice, env: Env) -> Self {
        Self::build(base, key, notice, env)
    }

    fn build(base: &str, key: MintKey, notice: Notice, env: Env) -> Self {
        Self {
            http: http_client(),
            url: format!("{base}{PATH}"),
            key,
            notice,
            env,
            state: Mutex::default(),
        }
    }

    /// One signed request. `attempt` counts from 1 and sets the wait after a server error.
    async fn once(&self, attempt: u32) -> Result<Minted, Failure> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| Failure::fatal("randomness unavailable"))?;
        let request = sign_request(&self.key, (self.env.now)(), &nonce);
        let unreachable = || Failure::retry(UNREACHABLE, backoff(attempt));
        let mut res = self
            .http
            .post(&self.url)
            .header("x-gentle-key", request.keyid)
            .header("x-gentle-timestamp", request.timestamp)
            .header("x-gentle-nonce", request.nonce)
            .header("x-gentle-signature", request.signature)
            // Said outright (the client leaves it out for an empty body): a proxy may refuse
            // a POST without it.
            .header(reqwest::header::CONTENT_LENGTH, "0")
            .body(Vec::<u8>::new())
            .send()
            .await
            .map_err(|_| unreachable())?;
        match res.status().as_u16() {
            200 => {}
            401 => return Err(Failure::fatal(UNAUTHORIZED)),
            413 => {
                return Err(Failure::fatal(
                    "the relay refused the pass request as too large",
                ));
            }
            429 => {
                return Err(Failure::limited(
                    retry_after(&res).unwrap_or(DEFAULT_RETRY_AFTER),
                ));
            }
            status @ 500..=599 => {
                return Err(Failure::retry(
                    format!("the relay could not mint a pass (status {status})"),
                    backoff(attempt),
                ));
            }
            status => {
                return Err(Failure::fatal(format!(
                    "unexpected answer from the relay (status {status})"
                )));
            }
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = res.chunk().await.map_err(|_| unreachable())? {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(Failure::fatal(UNUSABLE));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| Failure::fatal(UNUSABLE))
    }

    /// Checks an answer and turns it into the pass to keep.
    fn accept(&self, state: &mut State, minted: Minted) -> Result<Cached, Failure> {
        let token = Zeroizing::new(minted.token);
        let identity = TokenIdentity::parse(&token).map_err(|_| Failure::fatal(UNUSABLE))?;
        // The earlier of the two: neither the body nor the pass may claim more than the other.
        let exp = minted.exp.min(identity.exp);
        if exp <= (self.env.now)() {
            return Err(Failure::fatal(
                "the relay minted a pass that is already expired",
            ));
        }
        match &state.identity {
            Some(first) if !first.same_identity(&identity) => {
                return Err(Failure::fatal(
                    "the relay minted a pass for another identity than the first",
                ));
            }
            Some(_) => {}
            None => state.identity = Some(identity),
        }
        Ok(Cached { token, exp })
    }

    async fn fetch(&self, state: &mut State, attempts: u32) -> Result<Cached, Failure> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let failure = match self.once(attempt).await {
                Ok(minted) => return self.accept(state, minted),
                Err(failure) => failure,
            };
            match failure.wait {
                Some(wait) if attempt < attempts => (self.env.sleep)(wait).await,
                _ => return Err(failure),
            }
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl std::fmt::Debug for HttpTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTokens").finish_non_exhaustive()
    }
}

impl TokenProvider for HttpTokens {
    async fn token(&self) -> Result<String, TokenError> {
        // One refresh at a time: concurrent callers wait for it and share its result.
        let mut state = self.state.lock().await;
        let now = (self.env.now)();
        if let Some(c) = &state.cached
            && now.saturating_add(REFRESH_MARGIN_SECS) < c.exp
        {
            return Ok(c.token.to_string());
        }
        // A pass that still works covers for a failed refresh, so then one try is enough and
        // nothing sleeps; with none, the call retries.
        let fallback = state
            .cached
            .as_ref()
            .filter(|c| now < c.exp)
            .map(|c| c.token.to_string());
        if let Some(token) = &fallback
            && now < state.not_before
        {
            return Ok(token.clone());
        }
        let attempts = if fallback.is_some() { 1 } else { MAX_ATTEMPTS };
        match self.fetch(&mut state, attempts).await {
            Ok(cached) => {
                let token = cached.token.to_string();
                state.cached = Some(cached);
                state.not_before = 0;
                state.last_notice = None;
                Ok(token)
            }
            Err(failure) => {
                // The request may have taken most of its timeout: judge the pass by the clock
                // now, not by the one before the request.
                let still_valid = state
                    .cached
                    .as_ref()
                    .is_some_and(|c| (self.env.now)() < c.exp);
                let Some(token) = fallback.filter(|_| still_valid) else {
                    return Err(failure.error);
                };
                if let (true, Some(wait)) = (failure.limited, failure.wait) {
                    state.not_before = now.saturating_add(wait.as_secs());
                }
                let told = format!(
                    "relay pass refresh failed ({}); using the current pass until it expires",
                    failure.error.0
                );
                if state.last_notice.as_deref() != Some(told.as_str()) {
                    (self.notice)(&told);
                    state.last_notice = Some(told);
                }
                Ok(token)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{
            Mutex,
            atomic::{AtomicU64, Ordering::SeqCst},
        },
    };

    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use gentle_remote_relay::ControlConfig;
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    const T0: u64 = 1_800_000_000;

    fn jwt(sub: &str, exp: u64) -> String {
        let payload =
            URL_SAFE_NO_PAD.encode(json!({"sub": sub, "prof": "p", "exp": exp}).to_string());
        format!("aGVhZGVy.{payload}.c2ln")
    }

    fn minted(sub: &str, exp: u64) -> Reply {
        Reply::ok(json!({"token": jwt(sub, exp), "exp": exp}).to_string())
    }

    struct Reply {
        status: u16,
        retry_after: Option<&'static str>,
        body: String,
        /// Runs once the request has arrived, before the answer: time passing in flight.
        during: Option<Box<dyn Fn() + Send>>,
    }

    impl Reply {
        fn ok(body: String) -> Self {
            Self {
                status: 200,
                retry_after: None,
                body,
                during: None,
            }
        }
        fn status(status: u16) -> Self {
            Self {
                status,
                retry_after: None,
                body: String::new(),
                during: None,
            }
        }
        fn during(mut self, f: impl Fn() + Send + 'static) -> Self {
            self.during = Some(Box::new(f));
            self
        }
        fn limited(retry_after: Option<&'static str>) -> Self {
            Self {
                retry_after,
                ..Self::status(429)
            }
        }
        fn render(&self) -> String {
            let retry = self
                .retry_after
                .map_or(String::new(), |r| format!("retry-after: {r}\r\n"));
            format!(
                "HTTP/1.1 {} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{retry}\r\n{}",
                self.status,
                self.body.len(),
                self.body
            )
        }
    }

    /// A server that answers each request with the next scripted reply (a 500 once it runs out)
    /// and keeps the raw requests it saw.
    struct Fake {
        base: String,
        seen: Arc<Mutex<Vec<String>>>,
    }

    async fn fake(replies: Vec<Reply>) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
        tokio::spawn({
            let seen = seen.clone();
            async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => request.extend_from_slice(&chunk[..n]),
                        }
                    }
                    seen.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&request).into_owned());
                    let reply = queue
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_else(|| Reply::status(500));
                    if let Some(during) = &reply.during {
                        during();
                    }
                    let _ = socket.write_all(reply.render().as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            }
        });
        Fake { base, seen }
    }

    impl Fake {
        fn requests(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
        fn header(&self, n: usize, name: &str) -> String {
            let seen = self.seen.lock().unwrap();
            let prefix = format!("{name}: ");
            seen[n]
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .starts_with(&prefix)
                        .then(|| l[prefix.len()..].to_owned())
                })
                .unwrap_or_else(|| panic!("no {name} header in {}", seen[n]))
        }
    }

    /// A clock the test moves, and a sleeper that records what was asked and returns at once.
    struct Harness {
        clock: Arc<AtomicU64>,
        sleeps: Arc<Mutex<Vec<Duration>>>,
        notices: Arc<Mutex<Vec<String>>>,
        _dir: tempfile::TempDir,
        key_file: std::path::PathBuf,
    }

    fn harness() -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("mint-key");
        MintKey::create_new(&key_file).unwrap();
        Harness {
            clock: Arc::new(AtomicU64::new(T0)),
            sleeps: Arc::default(),
            notices: Arc::default(),
            _dir: dir,
            key_file,
        }
    }

    impl Harness {
        fn tokens(&self, base: &str) -> HttpTokens {
            let (clock, sleeps, notices) = (
                self.clock.clone(),
                self.sleeps.clone(),
                self.notices.clone(),
            );
            let env = Env {
                now: Arc::new(move || clock.load(SeqCst)),
                sleep: Arc::new(move |d| {
                    sleeps.lock().unwrap().push(d);
                    Box::pin(std::future::ready(()))
                }),
            };
            let notice: Notice = Arc::new(move |m| notices.lock().unwrap().push(m.to_owned()));
            HttpTokens::with_env(base, MintKey::load(&self.key_file).unwrap(), notice, env)
        }
        fn at(&self, secs: u64) {
            self.clock.store(secs, SeqCst);
        }
        fn slept(&self) -> Vec<Duration> {
            self.sleeps.lock().unwrap().clone()
        }
        fn noticed(&self) -> Vec<String> {
            self.notices.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn a_200_gives_the_token_and_the_request_is_signed_as_the_protocol_says() {
        let h = harness();
        let token = jwt("u", T0 + 300);
        let server = fake(vec![minted("u", T0 + 300)]).await;
        let tokens = h.tokens(&server.base);
        assert_eq!(tokens.token().await.unwrap(), token);
        assert_eq!(server.requests(), 1);
        let key = MintKey::load(&h.key_file).unwrap();
        let first_line = server.seen.lock().unwrap()[0]
            .lines()
            .next()
            .unwrap()
            .to_owned();
        assert_eq!(first_line, "POST /v1/issuer/mint HTTP/1.1");
        assert_eq!(server.header(0, "x-gentle-key"), key.keyid());
        assert_eq!(server.header(0, "x-gentle-timestamp"), T0.to_string());
        assert_eq!(server.header(0, "content-length"), "0");
        let nonce = URL_SAFE_NO_PAD
            .decode(server.header(0, "x-gentle-nonce"))
            .unwrap();
        assert_eq!(nonce.len(), 16);
        let signature = URL_SAFE_NO_PAD
            .decode(server.header(0, "x-gentle-signature"))
            .unwrap();
        let public = VerifyingKey::from_sec1_bytes(&key.public_sec1()).unwrap();
        public
            .verify(
                &canonical_message(&key.keyid(), T0, &nonce, b""),
                &Signature::from_slice(&signature).unwrap(),
            )
            .unwrap();
        assert!(h.slept().is_empty());
        assert!(h.noticed().is_empty());
    }

    #[tokio::test]
    async fn every_request_has_a_fresh_nonce() {
        let h = harness();
        let server = fake(vec![
            Reply::status(500),
            Reply::status(500),
            minted("u", T0 + 300),
        ])
        .await;
        h.tokens(&server.base).token().await.unwrap();
        let nonces: Vec<_> = (0..3).map(|n| server.header(n, "x-gentle-nonce")).collect();
        assert_eq!(
            nonces
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            3
        );
    }

    #[tokio::test]
    async fn the_token_is_cached_until_the_refresh_margin_then_fetched_again() {
        let h = harness();
        let (first, second) = (jwt("u", T0 + 300), jwt("u", T0 + 600));
        let server = fake(vec![minted("u", T0 + 300), minted("u", T0 + 600)]).await;
        let tokens = h.tokens(&server.base);
        assert_eq!(tokens.token().await.unwrap(), first);
        h.at(T0 + 300 - REFRESH_MARGIN_SECS - 1);
        assert_eq!(tokens.token().await.unwrap(), first);
        assert_eq!(server.requests(), 1);
        h.at(T0 + 300 - REFRESH_MARGIN_SECS);
        assert_eq!(tokens.token().await.unwrap(), second);
        assert_eq!(server.requests(), 2);
    }

    #[test]
    fn a_cached_token_is_never_handed_to_a_relay_refresh() {
        // The relay refreshes this long before expiry and needs a new token then.
        let lead = ControlConfig::default().refresh_lead_max.as_secs();
        assert!(
            REFRESH_MARGIN_SECS > lead,
            "{REFRESH_MARGIN_SECS} <= {lead}"
        );
    }

    #[tokio::test]
    async fn the_earlier_of_the_body_and_token_expiry_rules() {
        let h = harness();
        let body = json!({"token": jwt("u", T0 + 300), "exp": T0 + 5000}).to_string();
        let server = fake(vec![Reply::ok(body), minted("u", T0 + 900)]).await;
        let tokens = h.tokens(&server.base);
        tokens.token().await.unwrap();
        h.at(T0 + 300 - REFRESH_MARGIN_SECS);
        tokens.token().await.unwrap();
        assert_eq!(server.requests(), 2);
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_request() {
        let h = harness();
        let server = fake(vec![minted("u", T0 + 300)]).await;
        let tokens = h.tokens(&server.base);
        let (a, b) = tokio::join!(tokens.token(), tokens.token());
        assert_eq!(a.unwrap(), b.unwrap());
        assert_eq!(server.requests(), 1);
    }

    #[tokio::test]
    async fn a_401_is_the_operator_line_and_is_not_retried() {
        let h = harness();
        let server = fake(vec![Reply::status(401), minted("u", T0 + 300)]).await;
        let error = h.tokens(&server.base).token().await.unwrap_err();
        assert_eq!(
            error.0,
            "this Mac is not enrolled on the relay or was revoked (or its clock is more than a minute off); enrol its mint credential with gentle-remote-issuer enrol"
        );
        assert_eq!(error.0, UNAUTHORIZED);
        assert_eq!(server.requests(), 1);
        assert!(h.slept().is_empty());
    }

    #[tokio::test]
    async fn a_429_waits_for_retry_after_then_retries() {
        let h = harness();
        let server = fake(vec![Reply::limited(Some("2")), minted("u", T0 + 300)]).await;
        assert_eq!(
            h.tokens(&server.base).token().await.unwrap(),
            jwt("u", T0 + 300)
        );
        assert_eq!(h.slept(), [Duration::from_secs(2)]);
        assert_eq!(server.requests(), 2);
    }

    #[tokio::test]
    async fn retry_after_is_capped_and_has_a_default() {
        let h = harness();
        let server = fake(vec![
            Reply::limited(Some("99999")),
            Reply::limited(None),
            minted("u", T0 + 300),
        ])
        .await;
        h.tokens(&server.base).token().await.unwrap();
        assert_eq!(h.slept(), [Duration::from_secs(30), Duration::from_secs(5)]);
    }

    #[tokio::test]
    async fn a_garbled_retry_after_uses_the_default() {
        let h = harness();
        let server = fake(vec![Reply::limited(Some("soon")), minted("u", T0 + 300)]).await;
        h.tokens(&server.base).token().await.unwrap();
        assert_eq!(h.slept(), [Duration::from_secs(5)]);
    }

    #[tokio::test]
    async fn retries_are_bounded_and_the_next_call_starts_afresh() {
        let h = harness();
        let server = fake(vec![
            Reply::status(500),
            Reply::status(503),
            Reply::status(500),
            minted("u", T0 + 300),
        ])
        .await;
        let tokens = h.tokens(&server.base);
        let error = tokens.token().await.unwrap_err();
        assert_eq!(error.0, "the relay could not mint a pass (status 500)");
        assert_eq!(server.requests(), MAX_ATTEMPTS as usize);
        assert_eq!(h.slept(), [Duration::from_secs(1), Duration::from_secs(2)]);
        assert_eq!(tokens.token().await.unwrap(), jwt("u", T0 + 300));
    }

    #[tokio::test]
    async fn rate_limiting_that_never_ends_is_reported_after_the_attempts() {
        let h = harness();
        let server = fake((0..5).map(|_| Reply::limited(Some("1"))).collect()).await;
        let error = h.tokens(&server.base).token().await.unwrap_err();
        assert_eq!(
            error.0,
            "the relay is rate limiting pass requests; try again shortly"
        );
        assert_eq!(server.requests(), MAX_ATTEMPTS as usize);
    }

    #[tokio::test]
    async fn an_unreachable_relay_is_retried_then_reported_without_detail() {
        let h = harness();
        let dead = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        let error = h.tokens(&dead).token().await.unwrap_err();
        assert_eq!(error.0, "could not reach the relay to fetch a pass");
        assert_eq!(h.slept(), [Duration::from_secs(1), Duration::from_secs(2)]);
    }

    #[tokio::test]
    async fn other_answers_are_not_retried() {
        for (status, line) in [
            (413, "the relay refused the pass request as too large"),
            (404, "unexpected answer from the relay (status 404)"),
            (302, "unexpected answer from the relay (status 302)"),
        ] {
            let h = harness();
            let server = fake(vec![Reply::status(status), minted("u", T0 + 300)]).await;
            let error = h.tokens(&server.base).token().await.unwrap_err();
            assert_eq!(error.0, line);
            assert_eq!(server.requests(), 1, "{status}");
        }
    }

    #[tokio::test]
    async fn a_failed_refresh_serves_the_valid_token_and_says_so_once() {
        let h = harness();
        let first = jwt("u", T0 + 300);
        let server = fake(vec![
            minted("u", T0 + 300),
            Reply::status(500),
            Reply::status(500),
            minted("u", T0 + 600),
        ])
        .await;
        let tokens = h.tokens(&server.base);
        tokens.token().await.unwrap();
        h.at(T0 + 300 - REFRESH_MARGIN_SECS + 1);
        assert_eq!(tokens.token().await.unwrap(), first);
        assert_eq!(tokens.token().await.unwrap(), first);
        // One attempt each, no sleeping while a pass still works, and one notice.
        assert_eq!(server.requests(), 3);
        assert!(h.slept().is_empty());
        assert_eq!(
            h.noticed(),
            [
                "relay pass refresh failed (the relay could not mint a pass (status 500)); using the current pass until it expires"
            ]
        );
        // A success clears it, so the next failure is told again.
        assert_eq!(tokens.token().await.unwrap(), jwt("u", T0 + 600));
        assert_eq!(h.noticed().len(), 1);
    }

    #[tokio::test]
    async fn a_pass_that_expires_while_the_refresh_is_in_flight_is_not_served() {
        let h = harness();
        let clock = h.clock.clone();
        let server = fake(vec![
            minted("u", T0 + 300),
            // The pass is valid when the refresh starts and expired when the failure comes back.
            Reply::status(500).during(move || clock.store(T0 + 301, SeqCst)),
        ])
        .await;
        let tokens = h.tokens(&server.base);
        tokens.token().await.unwrap();
        h.at(T0 + 300 - 1);
        let error = tokens.token().await.unwrap_err();
        assert_eq!(error.0, "the relay could not mint a pass (status 500)");
        assert!(h.noticed().is_empty());
    }

    #[tokio::test]
    async fn a_pass_that_is_still_valid_after_the_failed_refresh_is_served() {
        let h = harness();
        let clock = h.clock.clone();
        let first = jwt("u", T0 + 300);
        let server = fake(vec![
            minted("u", T0 + 300),
            Reply::status(500).during(move || clock.store(T0 + 299, SeqCst)),
        ])
        .await;
        let tokens = h.tokens(&server.base);
        tokens.token().await.unwrap();
        h.at(T0 + 300 - REFRESH_MARGIN_SECS);
        assert_eq!(tokens.token().await.unwrap(), first);
        assert_eq!(h.noticed().len(), 1);
    }

    #[tokio::test]
    async fn an_expired_token_does_not_hide_a_failure() {
        let h = harness();
        let server = fake(vec![minted("u", T0 + 300), Reply::status(401)]).await;
        let tokens = h.tokens(&server.base);
        tokens.token().await.unwrap();
        h.at(T0 + 300);
        assert_eq!(tokens.token().await.unwrap_err().0, UNAUTHORIZED);
        assert!(h.noticed().is_empty());
    }

    #[tokio::test]
    async fn retry_after_defers_the_next_refresh_while_a_pass_still_works() {
        let h = harness();
        let first = jwt("u", T0 + 300);
        let server = fake(vec![
            minted("u", T0 + 300),
            Reply::limited(Some("7")),
            minted("u", T0 + 600),
        ])
        .await;
        let tokens = h.tokens(&server.base);
        tokens.token().await.unwrap();
        let t = T0 + 300 - REFRESH_MARGIN_SECS + 1;
        h.at(t);
        assert_eq!(tokens.token().await.unwrap(), first);
        assert_eq!(server.requests(), 2);
        h.at(t + 6);
        assert_eq!(tokens.token().await.unwrap(), first);
        assert_eq!(server.requests(), 2);
        h.at(t + 7);
        assert_eq!(tokens.token().await.unwrap(), jwt("u", T0 + 600));
        assert_eq!(server.requests(), 3);
        assert!(h.slept().is_empty());
    }

    #[tokio::test]
    async fn a_token_for_another_identity_is_refused() {
        let h = harness();
        let server = fake(vec![minted("u", T0 + 300), minted("other", T0 + 900)]).await;
        let tokens = h.tokens(&server.base);
        tokens.token().await.unwrap();
        h.at(T0 + 300);
        assert_eq!(
            tokens.token().await.unwrap_err().0,
            "the relay minted a pass for another identity than the first"
        );
    }

    #[tokio::test]
    async fn unusable_answers_are_refused_and_never_echo_the_token() {
        let secret = "SECRET-NOT-A-JWT";
        let bodies = [
            json!({"token": secret, "exp": T0 + 300}).to_string(),
            json!({"token": jwt("u", T0 + 300)}).to_string(),
            "not json".into(),
            format!("{{\"token\":\"{secret}\",\"exp\":\"soon\"}}"),
            // Valid, but longer than any answer should be.
            format!(
                "{}{}",
                json!({"token": jwt("u", T0 + 300), "exp": T0 + 300}),
                " ".repeat(MAX_BODY_BYTES)
            ),
        ];
        for body in bodies {
            let h = harness();
            let server = fake(vec![Reply::ok(body)]).await;
            let error = h.tokens(&server.base).token().await.unwrap_err();
            assert_eq!(
                error.0,
                "the relay answered a pass request with an unusable body"
            );
            assert!(!format!("{error:?} {error}").contains(secret));
            assert_eq!(server.requests(), 1);
        }
    }

    #[tokio::test]
    async fn a_pass_that_is_already_expired_is_refused() {
        let h = harness();
        let server = fake(vec![minted("u", T0)]).await;
        let error = h.tokens(&server.base).token().await.unwrap_err();
        assert_eq!(error.0, "the relay minted a pass that is already expired");
    }

    #[tokio::test]
    async fn debug_and_notices_never_hold_the_token_or_the_key() {
        let h = harness();
        let token = jwt("u", T0 + 300);
        let server = fake(vec![minted("u", T0 + 300), Reply::status(500)]).await;
        let tokens = h.tokens(&server.base);
        tokens.token().await.unwrap();
        h.at(T0 + 300 - REFRESH_MARGIN_SECS);
        tokens.token().await.unwrap();
        let key = std::fs::read(&h.key_file).unwrap();
        let shown = format!("{tokens:?}");
        assert!(!shown.contains(&token) && !shown.contains(&hex::encode(&key[1..])));
        assert!(h.noticed().iter().all(|n| !n.contains(&token)));
    }

    #[test]
    fn the_origin_must_be_a_canonical_https_origin() {
        let h = harness();
        let key = || MintKey::load(&h.key_file).unwrap();
        let silent: Notice = Arc::new(|_| {});
        assert!(HttpTokens::new("https://relay.example", key(), silent.clone()).is_ok());
        for bad in [
            "http://relay.example",
            "https://relay.example/",
            "https://relay.example/x",
            "https://user@relay.example",
            "relay.example",
            "",
        ] {
            assert_eq!(
                HttpTokens::new(bad, key(), silent.clone()).unwrap_err(),
                "relay origin must be a canonical HTTPS origin",
                "{bad}"
            );
        }
    }
}
