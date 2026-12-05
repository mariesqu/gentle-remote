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
/// After a failed fetch every call fails closed for this long, without calling the source again.
const FAILURE_BACKOFF: Duration = Duration::from_secs(30);
/// RFC 5280 serials are at most 20 octets (after the DER sign byte).
const MAX_SERIAL_LEN: usize = 20;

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
    ///
    /// Leading zero (DER sign) bytes are stripped first; serials of up to 20 bytes are converted
    /// to decimal exactly, longer ones are checked in hex only.
    ///
    /// Accepted ambiguity: a digits-only list key such as `1234` could be a hex serial or a decimal
    /// one, so it may match a different certificate's other form. That can only cause a rejection
    /// (fail closed), never an acceptance, and is accepted.
    pub fn is_listed(&self, serial_be: &[u8]) -> bool {
        let start = serial_be.iter().take_while(|b| **b == 0).count();
        let serial = &serial_be[start..];
        let hex: String = serial.iter().map(|b| format!("{b:02x}")).collect();
        if self.0.contains_key(&normalise(&hex)) {
            return true;
        }
        serial.len() <= MAX_SERIAL_LEN && self.0.contains_key(&decimal(serial))
    }
}

/// Big-endian bytes to decimal by repeated division of the byte array by 10 (plain arithmetic).
fn decimal(be: &[u8]) -> String {
    let mut n = be.to_vec();
    let mut digits = Vec::new();
    while n.iter().any(|b| *b != 0) {
        let mut rem = 0u16;
        for b in &mut n {
            let cur = (rem << 8) | u16::from(*b);
            *b = u8::try_from(cur / 10).unwrap_or(0); // cur <= 9 * 256 + 255, so cur / 10 <= 255
            rem = cur % 10;
        }
        digits.push(char::from(b'0' + u8::try_from(rem).unwrap_or(0)));
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.iter().rev().collect()
}

fn normalise(serial: &str) -> String {
    let s = serial.trim().to_ascii_lowercase();
    let t = s.trim_start_matches('0');
    if t.is_empty() { "0".into() } else { t.into() }
}

/// Where a fresh list comes from. The real HTTPS fetcher of [`REVOCATION_URL`] is a follow-up
/// (T20, registration exchange); this crate ships only the trait.
///
/// Implementations MUST bound their own fetch time (connect and total timeouts): the cache does
/// not hold its lock during `fetch`, but a call that has to fetch waits for it.
pub trait RevocationSource: Send + Sync {
    fn fetch(&self) -> Result<RevocationList, String>;
}

#[derive(Default)]
struct State {
    list: Option<(SystemTime, Arc<RevocationList>)>,
    failed_at: Option<SystemTime>,
}

/// Process-memory cache: a list is reused for 24 h, then refetched; never persisted.
/// A failed fetch is remembered for 30 s so callers fail closed without a refetch storm.
pub struct RevocationCache {
    source: Box<dyn RevocationSource>,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

impl RevocationCache {
    pub fn new(source: Box<dyn RevocationSource>, clock: Arc<dyn Clock>) -> Self {
        Self {
            source,
            clock,
            state: Mutex::new(State::default()),
        }
    }

    /// A list fetched less than 24 h ago, fetching if needed. Fails closed: when the cache is
    /// stale (or the clock moved backwards) and the fetch fails, there is no fallback to the old list.
    ///
    /// The lock is held only to check freshness and to store the result, never across `fetch`, so
    /// a fresh list is served immediately even while another call is fetching (a fetch only starts
    /// when no fresh list exists). Concurrent callers of a stale cache may each fetch once.
    pub fn current(&self) -> Result<Arc<RevocationList>, Error> {
        let now = self.clock.now();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, list)) = st.list.as_ref()
                && now.duration_since(*at).is_ok_and(|age| age < MAX_AGE)
            {
                return Ok(list.clone());
            }
            st.list = None;
            if st
                .failed_at
                .is_some_and(|f| now.duration_since(f).is_ok_and(|age| age < FAILURE_BACKOFF))
            {
                return Err(Error::NoFreshRevocationList);
            }
        }
        let fetched = self.source.fetch();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match fetched {
            Ok(list) => {
                let list = Arc::new(list);
                st.list = Some((now, list.clone()));
                st.failed_at = None;
                Ok(list)
            }
            Err(_) => {
                st.failed_at = Some(now);
                Err(Error::NoFreshRevocationList)
            }
        }
    }
}
