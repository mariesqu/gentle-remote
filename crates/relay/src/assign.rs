//! `POST /v1/assign` with backoff + jitter on 503 (`host-rate-limited`) and pre-auth 429.
use std::{fmt, time::Duration};

use serde::Deserialize;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::{
    RelayError, Secret,
    backoff::{BackoffConfig, backoff_delay},
    identity::TokenProvider,
    origin::{TransportPolicy, check_origin, fetch_token},
    random_unit, sleep_or_cancel,
};

const MAX_BODY: usize = 64 * 1024;

/// Result of a successful assign. `cell_url` is the origin to dial and the exact `relayOrigin`
/// expected in the host proof; it is kept byte-for-byte as the relay sent it.
#[derive(Clone)]
pub struct Assignment {
    pub cell_url: String,
    pub assignment_epoch: u64,
    pub(crate) lease: Secret,
}

impl Assignment {
    pub fn new(
        cell_url: impl Into<String>,
        assignment_epoch: u64,
        lease: impl Into<String>,
    ) -> Self {
        Self {
            cell_url: cell_url.into(),
            assignment_epoch,
            lease: Secret::new(lease),
        }
    }
}

impl fmt::Debug for Assignment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Assignment")
            .field("cell_url", &self.cell_url)
            .field("assignment_epoch", &self.assignment_epoch)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct AssignBody {
    v: u8,
    #[serde(rename = "cellUrl")]
    cell_url: String,
    #[serde(rename = "assignmentEpoch")]
    assignment_epoch: u64,
    lease: String,
}

/// HTTP client for the director: bounded time, never follows redirects (a redirect could move a
/// credential-bearing request to another origin).
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("static client configuration is valid")
}

fn retry_after(res: &reqwest::Response) -> Option<Duration> {
    res.headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

/// Requests an assignment from the director at `origin` (a plain origin, no trailing slash).
/// A fresh token is requested for every attempt. 503 and 429 are retried with jittered
/// exponential backoff, honouring `Retry-After` (capped at the backoff cap); any other failure
/// is returned immediately.
#[allow(clippy::too_many_arguments)] // one call site per concern; a config struct would only rename them
pub async fn assign<P: TokenProvider>(
    http: &reqwest::Client,
    origin: &str,
    provider: &P,
    relay_host_id: &str,
    reconnect: bool,
    backoff: &BackoffConfig,
    policy: &TransportPolicy,
    cancel: &CancellationToken,
) -> Result<Assignment, RelayError> {
    check_origin(origin, policy)?;
    for attempt in 0..backoff.max_attempts {
        let token = fetch_token(provider, policy, cancel).await?;
        let mut body = json!({ "v": 1, "relayHostId": relay_host_id });
        if reconnect {
            body["reconnect"] = json!(true);
        }
        let send = http
            .post(format!("{origin}/v1/assign"))
            .bearer_auth(&token)
            .json(&body)
            .send();
        let res = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(RelayError::Cancelled),
            r = send => r.map_err(|e| RelayError::Transport(e.without_url().to_string()))?,
        };
        let status = res.status().as_u16();
        match status {
            200 => return parse(res, policy).await,
            429 | 503 => {
                let hinted = retry_after(&res).unwrap_or_default().min(backoff.cap);
                let wait = backoff_delay(backoff, attempt, random_unit()).max(hinted);
                tracing::warn!(
                    status,
                    attempt,
                    wait_ms = wait.as_millis() as u64,
                    "assign throttled; backing off"
                );
                if attempt + 1 < backoff.max_attempts {
                    sleep_or_cancel(wait, cancel).await?;
                }
            }
            other @ (403 | 407) if is_html(&res) => {
                // Only the status and the content type are kept; never the body.
                return Err(RelayError::AssignProxyBlock(other));
            }
            other => return Err(RelayError::AssignStatus(other)),
        }
    }
    Err(RelayError::AssignExhausted(backoff.max_attempts))
}

fn is_html(res: &reqwest::Response) -> bool {
    res.headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with("text/html"))
}

async fn parse(
    mut res: reqwest::Response,
    policy: &TransportPolicy,
) -> Result<Assignment, RelayError> {
    let mut buf = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| RelayError::Transport(e.without_url().to_string()))?
    {
        if buf.len() + chunk.len() > MAX_BODY {
            return Err(RelayError::AssignResponse("body too large"));
        }
        buf.extend_from_slice(&chunk);
    }
    let b: AssignBody =
        serde_json::from_slice(&buf).map_err(|_| RelayError::AssignResponse("not valid json"))?;
    let has_origin_shape = (b.cell_url.starts_with("https://")
        || b.cell_url.starts_with("http://"))
        && !b
            .cell_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control());
    if b.v != 1 || !has_origin_shape || b.lease.is_empty() {
        return Err(RelayError::AssignResponse("unexpected fields"));
    }
    match check_origin(&b.cell_url, policy) {
        Ok(()) => {}
        Err(e @ RelayError::InsecureOrigin(_)) => return Err(e),
        Err(_) => return Err(RelayError::AssignResponse("unexpected fields")),
    }
    Ok(Assignment::new(b.cell_url, b.assignment_epoch, b.lease))
}
