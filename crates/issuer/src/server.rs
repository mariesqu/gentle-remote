//! Static JWKS over HTTP. Checks the key file per request so rotations are visible without a
//! restart, and re-parses it only when the file changed.
use std::{
    future::Future,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use tokio::net::TcpListener;

use crate::{KeyStore, store::PublicCache};

/// The same failure is logged at most this often; a polling relay would otherwise flood the log.
const LOG_REPEAT: Duration = Duration::from_secs(30);

struct AppState {
    store: KeyStore,
    cache: PublicCache,
    last_logged: Mutex<Option<(String, Instant)>>,
}

impl AppState {
    /// Logs why a request failed. The cause is an `IssuerError` display (paths and OS errors),
    /// never key material; the HTTP response itself stays empty.
    fn log_failure(&self, cause: &str) {
        let mut last = self
            .last_logged
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last
            .as_ref()
            .is_some_and(|(c, at)| c == cause && at.elapsed() < LOG_REPEAT)
        {
            return;
        }
        eprintln!("gentle-remote-issuer: jwks request failed: {cause}");
        *last = Some((cause.to_owned(), Instant::now()));
    }
}

async fn jwks(State(state): State<Arc<AppState>>) -> Response {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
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
    let (fired_tx, fired_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = async move {
        shutdown.await;
        let _ = fired_tx.send(());
    };
    let app = Router::new()
        .route("/jwks.json", get(jwks))
        .with_state(Arc::new(AppState {
            store: KeyStore::new(key_file),
            cache: PublicCache::default(),
            last_logged: Mutex::new(None),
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
