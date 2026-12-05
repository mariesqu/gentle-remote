//! Google attestation revocation status list with a 24 h in-memory cache (ADR-0016 Q4).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::SystemTime;

use crate::{Clock, Error};

/// Google's published status list (JSON `{"entries": {"<serial>": {"status": "REVOKED"|"SUSPENDED", ..}}}`),
/// documented at <https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status>.
pub const REVOCATION_URL: &str = "https://android.googleapis.com/attestation/status";
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Serials listed by Google, mapped to their status string (for example `REVOKED`).
#[derive(Debug, Clone, Default)]
pub struct RevocationList(HashMap<String, String>);

impl RevocationList {
    /// Build from `(serial, status)` pairs; serials are normalised to lowercase without leading zeros.
    pub fn from_entries<I: IntoIterator<Item = (String, String)>>(entries: I) -> Self {
        Self(
            entries
                .into_iter()
                .map(|(s, st)| (normalise(&s), st))
                .collect(),
        )
    }

    /// Policy: any listed serial (REVOKED, SUSPENDED or an unknown status) is rejected.
    /// Google lists serials in lowercase hex or decimal, so a certificate is checked in both forms.
    pub fn is_listed(&self, serial_be: &[u8]) -> bool {
        let hex: String = serial_be.iter().map(|b| format!("{b:02x}")).collect();
        let dec = (serial_be.len() <= 16).then(|| {
            serial_be
                .iter()
                .fold(0u128, |a, b| (a << 8) | u128::from(*b))
                .to_string()
        });
        self.0.contains_key(&normalise(&hex)) || dec.is_some_and(|d| self.0.contains_key(&d))
    }
}

fn normalise(serial: &str) -> String {
    let s = serial.trim().to_ascii_lowercase();
    let t = s.trim_start_matches('0');
    if t.is_empty() { "0".into() } else { t.into() }
}

/// Where a fresh list comes from. The real HTTPS fetcher of [`REVOCATION_URL`] is a follow-up
/// (T20, registration exchange); this crate ships only the trait.
pub trait RevocationSource: Send + Sync {
    fn fetch(&self) -> Result<RevocationList, String>;
}

/// Process-memory cache: a list is reused for 24 h, then refetched; never persisted.
pub struct RevocationCache {
    source: Box<dyn RevocationSource>,
    clock: Arc<dyn Clock>,
    cached: Mutex<Option<(SystemTime, Arc<RevocationList>)>>,
}

impl RevocationCache {
    pub fn new(source: Box<dyn RevocationSource>, clock: Arc<dyn Clock>) -> Self {
        Self {
            source,
            clock,
            cached: Mutex::new(None),
        }
    }

    /// A list fetched less than 24 h ago, fetching if needed. Fails closed: when the cache is
    /// stale (or the clock moved backwards) and the fetch fails, there is no fallback to the old list.
    pub fn current(&self) -> Result<Arc<RevocationList>, Error> {
        let now = self.clock.now();
        let mut slot = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, list)) = slot.as_ref()
            && now.duration_since(*at).is_ok_and(|age| age < MAX_AGE)
        {
            return Ok(list.clone());
        }
        *slot = None;
        let list = Arc::new(
            self.source
                .fetch()
                .map_err(|_| Error::NoFreshRevocationList)?,
        );
        *slot = Some((now, list.clone()));
        Ok(list)
    }
}
