//! Exponential backoff with jitter, and the auth-refresh schedule. Pure functions over an injected
//! random unit in `[0, 1)` so the bounds are testable.
use std::time::Duration;

/// Backoff for `/v1/assign` (503 `host-rate-limited`, pre-auth 429) and for reconnects.
#[derive(Debug, Clone)]
pub struct BackoffConfig {
    pub base: Duration,
    pub cap: Duration,
    /// Attempts for one `/v1/assign` call before giving up.
    pub max_attempts: u32,
}

impl Default for BackoffConfig {
    fn default() -> Self {
        // The relay's per-host assign limit clears in about 10 s (spike 1).
        Self {
            base: Duration::from_secs(1),
            cap: Duration::from_secs(60),
            max_attempts: 8,
        }
    }
}

/// "Equal jitter": uniformly in `[d/2, d]` where `d = min(cap, base * 2^attempt)`.
pub fn backoff_delay(cfg: &BackoffConfig, attempt: u32, unit: f64) -> Duration {
    let exp = cfg
        .base
        .saturating_mul(1u32 << attempt.min(20))
        .min(cfg.cap);
    let half = exp / 2;
    half + half.mul_f64(unit.clamp(0.0, 1.0))
}

/// Time to wait before refreshing a token that expires at `exp_secs`: fire `lead` before `exp`
/// where `lead` is uniform in `[min_lead, max_lead]`. Zero when already inside the window.
pub fn refresh_delay(
    exp_secs: u64,
    now_ms: u64,
    min_lead: Duration,
    max_lead: Duration,
    unit: f64,
) -> Duration {
    let lead = min_lead
        + max_lead
            .saturating_sub(min_lead)
            .mul_f64(unit.clamp(0.0, 1.0));
    let fire_at_ms = exp_secs
        .saturating_mul(1000)
        .saturating_sub(lead.as_millis() as u64);
    Duration::from_millis(fire_at_ms.saturating_sub(now_ms))
}
