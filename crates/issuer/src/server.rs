//! Static JWKS over HTTP, and, when enabled, the signed mint route. Checks the key file per request
//! so rotations are visible without a restart, and re-parses it only when the file changed.
use std::{
    collections::HashMap,
    future::Future,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use tokio::net::TcpListener;

use crate::{
    DEFAULT_TTL_SECS, EnrolCache, Enrolment, KeyStore, MintRequest,
    mint_auth::{
        BUSY_LOG, CACHE_FULL_LOG, Clocks, MAX_BODY_BYTES, MintError, MintGate, PATH, SignedHeaders,
    },
    store::PublicCache,
};
use std::{
    num::NonZeroUsize,
    sync::atomic::{AtomicUsize, Ordering},
};

/// The same failure is logged at most this often; a polling relay would otherwise flood the log.
const LOG_REPEAT: Duration = Duration::from_secs(30);
/// Distinct log lines remembered for throttling before the memory is reset.
const LOG_MEMORY: usize = 64;
/// What a 429 for a busy issuer tells the caller to wait.
const BUSY_RETRY_AFTER_SECS: u64 = 1;
const INTERNAL_LOG: &str = "stored enrolment data is unusable";

/// Where log lines go; `None` at the entry points means stderr.
pub type LogSink = Arc<dyn Fn(&str) + Send + Sync>;

/// A mint gate with its clock type erased, so the server state is not generic.
trait Admit: Send {
    fn admit(
        &mut self,
        h: &SignedHeaders,
        body: &[u8],
        enrolments: &[Enrolment],
    ) -> Result<MintRequest, MintError>;
}

impl<C: Clocks + Send> Admit for MintGate<C> {
    fn admit(
        &mut self,
        h: &SignedHeaders,
        body: &[u8],
        enrolments: &[Enrolment],
    ) -> Result<MintRequest, MintError> {
        MintGate::admit(self, h, body, enrolments).map(Enrolment::mint_request)
    }
}

struct AppState {
    store: KeyStore,
    cache: PublicCache,
    enrols: EnrolCache,
    /// `Some` only when minting is on.
    gate: Option<Mutex<Box<dyn Admit>>>,
    /// Mints running now, and the most allowed: the guard that runs before any authentication.
    in_flight: Arc<AtomicUsize>,
    max_in_flight: usize,
    log: LogSink,
    last_logged: Mutex<HashMap<String, Instant>>,
}

impl AppState {
    fn log_line(&self, line: String) {
        let mut last = self
            .last_logged
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.get(&line).is_some_and(|at| at.elapsed() < LOG_REPEAT) {
            return;
        }
        if last.len() >= LOG_MEMORY {
            last.clear();
        }
        (self.log)(&line);
        last.insert(line, Instant::now());
    }

    /// Logs why a request failed. The cause is an `IssuerError` display (paths and OS errors),
    /// never key material; the HTTP response itself stays empty.
    fn log_failure(&self, cause: &str) {
        self.log_line(format!(
            "gentle-remote-issuer: jwks request failed: {cause}"
        ));
    }

    fn log_mint(&self, cause: &str) {
        self.log_line(format!("gentle-remote-issuer: mint failed: {cause}"));
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn jwks(State(state): State<Arc<AppState>>) -> Response {
    let now = unix_now();
    let worker = Arc::clone(&state);
    // File access is blocking.
    let result = tokio::task::spawn_blocking(move || {
        worker
            .store
            .public_keys(&worker.cache)
            .map(|keys| keys.jwks(now))
    })
    .await;
    match result {
        Ok(Ok(body)) => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "public, max-age=60"),
            ],
            body.to_string(),
        )
            .into_response(),
        Ok(Err(e)) => {
            state.log_failure(&e.to_string());
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            state.log_failure(&format!("worker failed: {e}"));
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Everything blocking in one mint: the enrolment file, the gate, the key file and the signature.
/// Never logs a key id, a header or a token.
fn mint_blocking(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(String, u64), MintError> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or(MintError::Unauthorized)
    };
    let h = SignedHeaders::parse(
        header("x-gentle-key")?,
        header("x-gentle-timestamp")?,
        header("x-gentle-nonce")?,
        header("x-gentle-signature")?,
    )?;
    let internal = |what: &str, cause: String| {
        state.log_mint(&format!("{what}: {cause}"));
        MintError::Internal
    };
    let enrolments = state
        .store
        .enrolments(&state.enrols)
        .map_err(|e| internal("enrolments", e.to_string()))?;
    let who = {
        let gate = state.gate.as_ref().ok_or(MintError::Internal)?;
        let mut gate = gate.lock().unwrap_or_else(PoisonError::into_inner);
        gate.admit(&h, body, &enrolments)
    }
    .inspect_err(|e| match e {
        MintError::Internal => state.log_mint(INTERNAL_LOG),
        MintError::CacheFull => state.log_mint(CACHE_FULL_LOG),
        MintError::Unauthorized | MintError::RateLimited | MintError::GlobalLimited => {}
    })?;
    let now = unix_now();
    let token = state
        .store
        .load()
        .and_then(|issuer| issuer.mint(&who, DEFAULT_TTL_SECS, now))
        .map_err(|e| internal("signing", e.to_string()))?;
    Ok((token, now + DEFAULT_TTL_SECS))
}

/// One running mint; returns its slot when dropped, wherever the blocking work ends.
struct Permit(Arc<AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_permit(counter: &Arc<AtomicUsize>, max: usize) -> Option<Permit> {
    if counter.fetch_add(1, Ordering::AcqRel) >= max {
        counter.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    Some(Permit(Arc::clone(counter)))
}

fn too_many(retry_after_secs: u64) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, retry_after_secs.to_string())],
    )
        .into_response()
}

async fn mint(State(state): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> Response {
    // Before any parsing or signature check: unauthenticated requests are not rate limited by the
    // gate, so this keeps them from piling up in the blocking pool.
    let Some(permit) = try_permit(&state.in_flight, state.max_in_flight) else {
        state.log_mint(BUSY_LOG);
        return too_many(BUSY_RETRY_AFTER_SECS);
    };
    let worker = Arc::clone(&state);
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        mint_blocking(&worker, &headers, &body)
    })
    .await;
    match result {
        Ok(Ok((token, exp))) => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            serde_json::json!({ "token": token, "exp": exp }).to_string(),
        )
            .into_response(),
        Ok(Err(MintError::Unauthorized)) => StatusCode::UNAUTHORIZED.into_response(),
        Ok(Err(e)) if e.retry_after_secs().is_some() => {
            too_many(e.retry_after_secs().unwrap_or(BUSY_RETRY_AFTER_SECS))
        }
        Ok(Err(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        Err(e) => {
            state.log_mint(&format!("worker failed: {e}"));
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// How long in-flight requests may finish after `shutdown` before `serve` returns anyway.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Serves `GET /jwks.json` on `listener` until `shutdown` resolves (graceful, drained for at most
/// [`DRAIN_TIMEOUT`]).
pub async fn serve(
    listener: TcpListener,
    key_file: PathBuf,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    serve_with_drain(listener, key_file, shutdown, DRAIN_TIMEOUT).await
}

/// Like [`serve`] with an explicit drain cap: a client that never finishes its request cannot keep
/// the process from stopping on SIGTERM past `drain`.
pub async fn serve_with_drain(
    listener: TcpListener,
    key_file: PathBuf,
    shutdown: impl Future<Output = ()> + Send + 'static,
    drain: Duration,
) -> std::io::Result<()> {
    run(listener, key_file, shutdown, drain, None, None).await
}

/// Like [`serve`], and also mounts `POST /v1/issuer/mint`, admitting requests through `gate`.
/// Returns an error before serving when the enrolment file is unreadable or insecure (a missing
/// file is an empty one). At most `max_in_flight` mints run at once; more get a 429 before any
/// work. `log` receives each log line; `None` writes them to stderr.
pub async fn serve_with_mint<C: Clocks + Send + 'static>(
    listener: TcpListener,
    key_file: PathBuf,
    shutdown: impl Future<Output = ()> + Send + 'static,
    gate: MintGate<C>,
    max_in_flight: NonZeroUsize,
    log: Option<LogSink>,
) -> std::io::Result<()> {
    KeyStore::new(key_file.clone())
        .enrolments(&EnrolCache::default())
        .map_err(std::io::Error::other)?;
    run(
        listener,
        key_file,
        shutdown,
        DRAIN_TIMEOUT,
        Some((Box::new(gate), max_in_flight.get())),
        log,
    )
    .await
}

async fn run(
    listener: TcpListener,
    key_file: PathBuf,
    shutdown: impl Future<Output = ()> + Send + 'static,
    drain: Duration,
    mint_cfg: Option<(Box<dyn Admit>, usize)>,
    log: Option<LogSink>,
) -> std::io::Result<()> {
    let (fired_tx, fired_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = async move {
        shutdown.await;
        let _ = fired_tx.send(());
    };
    let mut app = Router::new().route("/jwks.json", get(jwks));
    let (gate, max_in_flight) = match mint_cfg {
        Some((gate, max)) => (Some(gate), max),
        None => (None, 0),
    };
    if gate.is_some() {
        app = app.route(
            PATH,
            post(mint).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)),
        );
    }
    let app = app.with_state(Arc::new(AppState {
        store: KeyStore::new(key_file),
        cache: PublicCache::default(),
        enrols: EnrolCache::default(),
        gate: gate.map(Mutex::new),
        in_flight: Arc::new(AtomicUsize::new(0)),
        max_in_flight,
        log: log.unwrap_or_else(|| Arc::new(|line| eprintln!("{line}"))),
        last_logged: Mutex::new(HashMap::new()),
    }));
    let serving = axum::serve(listener, app).with_graceful_shutdown(shutdown);
    tokio::select! {
        result = serving => result,
        () = async {
            let _ = fired_rx.await;
            tokio::time::sleep(drain).await;
        } => Ok(()),
    }
}
