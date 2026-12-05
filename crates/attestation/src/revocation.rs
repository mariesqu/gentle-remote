//! Google attestation revocation status list with a 24 h in-memory cache (ADR-0016 Q4).

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;
use std::time::SystemTime;

use crate::{Clock, Error};

/// Google's published status list (JSON `{"entries": {"<serial>": {"status": "REVOKED"|"SUSPENDED", ..}}}`),
/// documented at <https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status>.
pub const REVOCATION_URL: &str = "https://android.googleapis.com/attestation/status";
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// After a failed fetch every call fails closed for this long, without calling the source again.
/// Kept short: a transient failure must not block registrations for long.
const FAILURE_BACKOFF: Duration = Duration::from_secs(5);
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
/// not hold its lock during `fetch`, but concurrent callers wait for the one fetch in flight, and
/// that wait is bounded only by the source's own timeout.
/// A source must not call back into the cache (it would wait on itself).
/// The error string is surfaced in [`Error::NoFreshRevocationList`]: it must carry no secrets.
pub trait RevocationSource: Send + Sync {
    fn fetch(&self) -> Result<RevocationList, String>;
}

#[derive(Default)]
struct State {
    list: Option<(SystemTime, Arc<RevocationList>)>,
    failed_at: Option<SystemTime>,
    /// Message of the most recent failed fetch.
    last_error: String,
    in_flight: bool,
    /// Incremented when a fetch completes (either way), so waiters can tell theirs finished.
    generation: u64,
}

/// Process-memory cache: a list is reused for 24 h, then refetched; never persisted.
/// A failed fetch is remembered for 5 s so callers fail closed without a refetch storm.
pub struct RevocationCache {
    source: Box<dyn RevocationSource>,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    done: Condvar,
}

/// Clears the in-flight marker and wakes the waiters, also if the fetching call unwinds.
struct FlightGuard<'a>(&'a RevocationCache);

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.in_flight = false;
        st.generation += 1;
        drop(st);
        self.0.done.notify_all();
    }
}

fn fresh(st: &State, now: SystemTime) -> Option<Arc<RevocationList>> {
    let (at, list) = st.list.as_ref()?;
    now.duration_since(*at)
        .is_ok_and(|age| age < MAX_AGE)
        .then(|| list.clone())
}

impl RevocationCache {
    pub fn new(source: Box<dyn RevocationSource>, clock: Arc<dyn Clock>) -> Self {
        Self {
            source,
            clock,
            state: Mutex::new(State::default()),
            done: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A list fetched less than 24 h ago, fetching if needed. Fails closed: when the cache is
    /// stale (or the clock moved backwards) and the fetch fails, there is no fallback to the old list.
    ///
    /// Single flight: a fresh list is returned under a short lock; otherwise exactly one caller
    /// marks a fetch in flight, releases the lock, fetches, stores the result and wakes the others,
    /// who wait for that outcome instead of fetching themselves. The lock is never held across
    /// `fetch`. The wait is bounded only by the source's own timeout (see [`RevocationSource`]).
    ///
    /// A failure is stamped with the clock read after the fetch returned (and never moves backwards),
    /// and calls within 5 s of it get [`Error::RevocationBackoff`] without a fetch.
    pub fn current(&self) -> Result<Arc<RevocationList>, Error> {
        let mut st = self.lock();
        loop {
            let now = self.clock.now();
            if let Some(list) = fresh(&st, now) {
                return Ok(list);
            }
            if st.in_flight {
                let seen = st.generation;
                while st.in_flight && st.generation == seen {
                    st = self.done.wait(st).unwrap_or_else(|e| e.into_inner());
                }
                // The fetch we waited for finished: use its stored outcome.
                if let Some(list) = fresh(&st, self.clock.now()) {
                    return Ok(list);
                }
                if !st.in_flight {
                    return Err(Error::NoFreshRevocationList(st.last_error.clone()));
                }
                continue;
            }
            if st
                .failed_at
                .is_some_and(|f| now.duration_since(f).is_ok_and(|age| age < FAILURE_BACKOFF))
            {
                return Err(Error::RevocationBackoff);
            }
            st.in_flight = true;
            st.last_error = "revocation fetch aborted".into();
            drop(st);
            let guard = FlightGuard(self);
            let fetched = self.source.fetch();
            let after = self.clock.now();
            let mut st = self.lock();
            let out = match fetched {
                Ok(list) => {
                    // Never replace a list that is still fresh (a newer one) with this older result.
                    if let Some(newer) = fresh(&st, after) {
                        Ok(newer)
                    } else {
                        let list = Arc::new(list);
                        st.list = Some((now, list.clone()));
                        st.failed_at = None;
                        Ok(list)
                    }
                }
                Err(msg) => {
                    if st.failed_at.is_none_or(|f| f < after) {
                        st.failed_at = Some(after);
                    }
                    st.last_error = msg.clone();
                    // Re-check: a fresh list wins over an error.
                    fresh(&st, after).ok_or(Error::NoFreshRevocationList(msg))
                }
            };
            drop(st);
            drop(guard);
            return out;
        }
    }
}
