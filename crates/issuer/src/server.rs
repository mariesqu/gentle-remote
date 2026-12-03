//! Static JWKS over HTTP. Reads the key file per request so rotations are visible without restart.
use std::{
    future::Future,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use tokio::net::TcpListener;

use crate::KeyStore;

async fn jwks(State(store): State<Arc<KeyStore>>) -> Response {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let store = Arc::clone(&store);
    // File access is blocking; the response never carries the failure cause.
    match tokio::task::spawn_blocking(move || store.load().map(|i| i.jwks(now))).await {
        Ok(Ok(body)) => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "public, max-age=60"),
            ],
            body.to_string(),
        )
            .into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Serves `GET /jwks.json` on `listener` until `shutdown` resolves (graceful).
pub async fn serve(
    listener: TcpListener,
    key_file: PathBuf,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let app = Router::new()
        .route("/jwks.json", get(jwks))
        .with_state(Arc::new(KeyStore::new(key_file)));
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}
