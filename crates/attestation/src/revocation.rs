//! Google attestation revocation status list with a 24 h in-memory cache (ADR-0016 Q4).
//!
//! Trade-offs, all deliberate:
//!
//! - A list that is not fresh is dropped, never served later. That includes a list that looks
//!   newer than the clock after a backward clock step. This is fail closed: availability yields
//!   to never trusting a stale or future-stamped list.
//! - The failure stamp (`failed_at`) may move backwards on a clock step. The cost is at most one
//!   extra fetch before the 5 s backoff re-arms.
//! - Callers MUST log [`Error::detail`] server-side: `Display` of
//!   [`Error::NoFreshRevocationList`] is static by design and carries no detail.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::ThreadId;
use std::time::{Duration, Instant, SystemTime};

use crate::{Clock, Error};

/// Google's published status list (JSON `{"entries": {"<serial>": {"status": "REVOKED"|"SUSPENDED", ..}}}`),
/// documented at <https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status>.
pub const REVOCATION_URL: &str = "https://android.googleapis.com/attestation/status";
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// After a failed fetch every call fails closed for this long, without calling the source again.
/// Kept short: a transient failure must not block registrations for long.
const FAILURE_BACKOFF: Duration = Duration::from_secs(5);
/// A waiter gives up on the fetch in flight after this long.
const MAX_WAIT: Duration = Duration::from_secs(60);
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
/// that wait is capped at 60 s, after which the waiter fails closed.
/// A source must not call back into the cache: such a call gets [`Error::RevocationReentrant`].
/// The error string is kept in [`Error::NoFreshRevocationList`]'s detail (never in its Display):
/// it is for server-side logging and must still carry no secrets.
pub trait RevocationSource: Send + Sync {
    fn fetch(&self) -> Result<RevocationList, String>;
}

#[derive(Default)]
struct State {
    list: Option<(SystemTime, Arc<RevocationList>)>,
    failed_at: Option<SystemTime>,
    /// The thread running the fetch in flight, if any.
    in_flight: Option<ThreadId>,
    /// Incremented when a fetch completes (either way), so waiters can tell theirs finished.
    generation: u64,
    /// Outcome of the flight that produced `generation`, handed to its waiters.
    outcome: Option<Result<Arc<RevocationList>, Error>>,
    /// Test only: callers currently waiting on the flight in progress.
    #[cfg(test)]
    waiters: usize,
}

/// Process-memory cache: a list is reused for 24 h, then refetched; never persisted.
/// A failed fetch is remembered for 5 s so callers fail closed without a refetch storm.
pub struct RevocationCache {
    source: Box<dyn RevocationSource>,
    clock: Arc<dyn Clock>,
    wait_cap: Duration,
    state: Mutex<State>,
    done: Condvar,
}

/// If the fetching call unwinds, clears the in-flight marker, records an error outcome and wakes
/// the waiters. Disarmed on the normal path, which does the same under its own lock.
struct FlightGuard<'a> {
    cache: &'a RevocationCache,
    armed: bool,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut st = self.cache.lock();
        st.in_flight = None;
        st.generation += 1;
        st.outcome = Some(Err(no_fresh("revocation fetch aborted")));
        drop(st);
        self.cache.done.notify_all();
    }
}

fn no_fresh(detail: &str) -> Error {
    Error::NoFreshRevocationList {
        detail: detail.into(),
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
        Self::with_wait_cap(source, clock, MAX_WAIT)
    }

    /// Like [`Self::new`] with an explicit cap on how long a waiter waits for the fetch in flight.
    pub(crate) fn with_wait_cap(
        source: Box<dyn RevocationSource>,
        clock: Arc<dyn Clock>,
        wait_cap: Duration,
    ) -> Self {
        Self {
            source,
            clock,
            wait_cap,
            state: Mutex::new(State::default()),
            done: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Test only: block until `n` callers are provably inside the condvar wait (the count is
    /// raised under the state lock, which only the wait releases).
    #[cfg(test)]
    pub(crate) fn wait_for_waiters(&self, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if self.lock().waiters >= n {
                return;
            }
            assert!(Instant::now() < deadline, "waiters never arrived");
            std::thread::yield_now();
        }
    }

    /// A list fetched less than 24 h ago, fetching if needed. Fails closed: when the cache is
    /// stale (or the clock moved backwards) and the fetch fails, there is no fallback to the old list.
    ///
    /// Single flight: a fresh list is returned under a short lock; otherwise exactly one caller
    /// marks a fetch in flight, releases the lock, fetches, stores the result and wakes the others,
    /// who wait for that outcome instead of fetching themselves. The lock is never held across
    /// `fetch`. A waiter gives up after the wait cap (60 s) with [`Error::NoFreshRevocationList`];
    /// a source that calls back into the cache gets [`Error::RevocationReentrant`] at once.
    ///
    /// A list that is not fresh (including one from the "future" after a backward clock step) is
    /// dropped, never served later. A fetched list is stamped with the clock read BEFORE the fetch
    /// started, so its lifetime never exceeds 24 h after the source produced it; a failure is
    /// stamped with the clock read after the fetch returned, always overwrites `failed_at`, and
    /// calls within 5 s after it get [`Error::RevocationBackoff`] without a fetch.
    pub fn current(&self) -> Result<Arc<RevocationList>, Error> {
        let mut st = self.lock();
        let now = self.clock.now();
        if let Some(list) = fresh(&st, now) {
            return Ok(list);
        }
        st.list = None;
        if st
            .failed_at
            .is_some_and(|f| now.duration_since(f).is_ok_and(|age| age < FAILURE_BACKOFF))
        {
            return Err(Error::RevocationBackoff);
        }
        if let Some(owner) = st.in_flight {
            if owner == std::thread::current().id() {
                return Err(Error::RevocationReentrant);
            }
            let seen = st.generation;
            let deadline = Instant::now() + self.wait_cap;
            #[cfg(test)]
            {
                st.waiters += 1;
            }
            while st.generation == seen {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    #[cfg(test)]
                    {
                        st.waiters -= 1;
                    }
                    return Err(no_fresh("timed out waiting for the revocation fetch"));
                }
                st = self
                    .done
                    .wait_timeout(st, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            #[cfg(test)]
            {
                st.waiters -= 1;
            }
            return st
                .outcome
                .clone()
                .unwrap_or_else(|| Err(no_fresh("revocation fetch aborted")));
        }
        st.in_flight = Some(std::thread::current().id());
        drop(st);
        let mut guard = FlightGuard {
            cache: self,
            armed: true,
        };
        let before = self.clock.now();
        let fetched = self.source.fetch();
        let after = self.clock.now();
        let mut st = self.lock();
        // Single flight: nobody else writes, so store unconditionally.
        let out = match fetched {
            Ok(list) => {
                let list = Arc::new(list);
                st.list = Some((before, list.clone()));
                st.failed_at = None;
                Ok(list)
            }
            Err(detail) => {
                st.failed_at = Some(after);
                Err(Error::NoFreshRevocationList {
                    detail: detail.into(),
                })
            }
        };
        st.in_flight = None;
        st.generation += 1;
        st.outcome = Some(out.clone());
        guard.armed = false;
        drop(st);
        self.done.notify_all();
        out
    }
}
