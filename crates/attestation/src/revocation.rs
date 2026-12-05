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
//! - The detail text of a failed HTTP fetch starts with one of the stable prefixes
//!   `transport:`, `http-status:`, `too-large:`, `deadline:`, `parse:`; they are the contract.
//!   (The cache itself adds `revocation fetch aborted` and `timed out waiting ...`.)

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
    ///
    /// Google's rule (<https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status>):
    /// the key is the certificate's top-level X.509 `serialNumber` integer in lowercase base 16
    /// with leading zeros stripped. "Some factory-provisioned attestation certificates have
    /// hexadecimal serial numbers that contain only digits 0 through 9": a digits-only key is
    /// therefore hex, never decimal, so matching is by hex only. Leading zero (DER sign) bytes
    /// are stripped first.
    ///
    /// Google's JSON schema for the list gives every key the `propertyNames` pattern
    /// `^[a-f1-9][a-f0-9]*$` (lowercase hex digits, no leading zero) and says to "Convert ... in
    /// base 16, not base 10"; so a conforming key is hex by definition. The parser is more
    /// tolerant than the schema on purpose: a key with uppercase, leading zeros or surrounding
    /// blanks is normalised and still listed (dropping it would let a revoked key through), and a
    /// non-hex key is kept but can never equal a hex serial.
    pub fn is_listed(&self, serial_be: &[u8]) -> bool {
        let start = serial_be.iter().take_while(|b| **b == 0).count();
        let hex: String = serial_be[start..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        self.0.contains_key(&normalise(&hex))
    }

    /// Parse Google's status document: `{"entries": {"<hex serial>": {"status": "REVOKED" |
    /// "SUSPENDED", "expires"?, "reason"?, "comment"?}}}`. `entries` and every `status` are
    /// required; anything else malformed is an error (the caller fails closed). A status string
    /// other than the two documented ones is still listed (and so rejected).
    pub fn parse(json: &[u8]) -> Result<Self, String> {
        #[derive(serde::Deserialize)]
        struct Document {
            entries: HashMap<String, Entry>,
        }
        #[derive(serde::Deserialize)]
        struct Entry {
            status: String,
        }
        let doc: Document = serde_json::from_slice(json)
            .map_err(|e| format!("malformed revocation status list: {e}"))?;
        Ok(Self::from_entries(
            doc.entries
                .into_iter()
                .map(|(serial, e)| (serial, e.status)),
        ))
    }
}

/// Longest status document accepted (the real one is a few hundred KiB at most).
pub(crate) const MAX_BODY: u64 = 16 * 1024 * 1024;
/// Connect timeout, and the total time (request start to last body byte) of [`HttpRevocationSource`].
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Size of one body read, so the total deadline is checked at least every 16 KiB.
const CHUNK: usize = 16 * 1024;

/// The production [`RevocationSource`]: an HTTPS GET of [`REVOCATION_URL`] (rustls; no redirects,
/// plain HTTP refused), a 10 s connect timeout and a 10 s TOTAL budget, body capped at 16 MiB,
/// parsed with [`RevocationList::parse`]. Any failure is an `Err` whose text starts with a
/// stable class prefix (`transport:`, `http-status:`, `too-large:`, `deadline:` or `parse:`)
/// for server-side logs; the cache turns it into a fail-closed rejection.
///
/// The total bound is enforced by the caller's wait: `fetch` runs the blocking exchange on a
/// dedicated `std::thread` and waits for its result on a channel with `recv_timeout`, using the
/// time left of the 10 s budget measured from the start of `fetch`. On expiry it returns
/// `deadline:` and the worker is detached: it ends and drops its client on its own (the client
/// and [`read_status_body`] carry the same budget, so it does not linger long). The caller
/// is therefore bounded by about 10 s whatever the client does. The call still BLOCKS the
/// calling thread for up to that budget: from async code call it through `spawn_blocking`.
/// The reqwest blocking client owns an internal runtime and must not be created or dropped
/// inside an async context; building and dropping it on the worker thread keeps that rule.
/// `new` does no I/O and holds no client.
///
/// A reqwest error for which `is_timeout()` is true (from `send` or from a body read) is
/// classed `deadline:`, not `transport:`.
///
/// Tests cover the request against a local plain-HTTP server. There is no test from inside a
/// tokio runtime: `tokio` is in `Cargo.lock`
/// only as a transitive dependency of reqwest, and making it a dev-dependency would change
/// `Cargo.lock`, outside the scope of this change.
pub struct HttpRevocationSource {
    url: String,
    https_only: bool,
    /// Total time budget of one `fetch` (production: [`HTTP_TIMEOUT`]).
    budget: Duration,
    /// Test only: stands in for the HTTP exchange run on the worker thread.
    #[cfg(test)]
    exchange: Option<Arc<TestExchange>>,
}

/// Test only: the stand-in for the exchange, given the start instant and the budget.
#[cfg(test)]
pub(crate) type TestExchange =
    dyn Fn(Instant, Duration) -> Result<RevocationList, String> + Send + Sync;

impl HttpRevocationSource {
    /// Does no network I/O and builds no client (see the type documentation).
    #[allow(clippy::unnecessary_wraps)] // kept fallible: the public signature predates the change
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            url: REVOCATION_URL.into(),
            https_only: true,
            budget: HTTP_TIMEOUT,
            #[cfg(test)]
            exchange: None,
        })
    }

    /// Test only: a plain-HTTP source for a local server.
    #[cfg(test)]
    pub(crate) fn for_test(url: String, https_only: bool) -> Self {
        Self::for_test_with_budget(url, https_only, HTTP_TIMEOUT)
    }

    /// Test only: like [`Self::for_test`] with a short total budget.
    #[cfg(test)]
    pub(crate) fn for_test_with_budget(url: String, https_only: bool, budget: Duration) -> Self {
        Self {
            url,
            https_only,
            budget,
            exchange: None,
        }
    }

    /// Test only: a source whose worker thread runs `exchange` instead of the HTTP request.
    #[cfg(test)]
    pub(crate) fn for_test_with_exchange(budget: Duration, exchange: Arc<TestExchange>) -> Self {
        Self {
            url: String::new(),
            https_only: false,
            budget,
            exchange: Some(exchange),
        }
    }

    /// Test only: the configured URL.
    #[cfg(test)]
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// Test only: whether plain HTTP is refused.
    #[cfg(test)]
    pub(crate) fn https_only(&self) -> bool {
        self.https_only
    }
}

/// The blocking exchange; runs on its own thread (see [`HttpRevocationSource`]).
pub(crate) fn http_fetch(
    url: &str,
    https_only: bool,
    start: Instant,
    budget: Duration,
) -> Result<RevocationList, String> {
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(budget)
        .timeout(budget)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(https_only)
        .build()
        .map_err(|e| format!("transport: cannot build the HTTP client: {e}"))?;
    let resp = client.get(url).send().map_err(|e| {
        if e.is_timeout() {
            format!("deadline: request timed out: {e}")
        } else {
            format!("transport: request failed: {e}")
        }
    })?;
    let status = resp.status().as_u16();
    read_status_body(status, resp, body_deadline(start, budget))
}

/// True once `elapsed` has used up `budget`.
pub(crate) fn budget_spent(elapsed: Duration, budget: Duration) -> bool {
    elapsed >= budget
}

/// The body deadline: true once `budget` has passed since `start`.
pub(crate) fn body_deadline(start: Instant, budget: Duration) -> impl Fn() -> bool {
    move || budget_spent(start.elapsed(), budget)
}

impl RevocationSource for HttpRevocationSource {
    fn fetch(&self) -> Result<RevocationList, String> {
        let start = Instant::now();
        let budget = self.budget;
        let url = self.url.clone();
        let https_only = self.https_only;
        #[cfg(test)]
        let exchange = self.exchange.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        // Detached on purpose: on a deadline the worker finishes and drops on its own.
        std::thread::Builder::new()
            .name("revocation-fetch".into())
            .spawn(move || {
                #[cfg(test)]
                if let Some(exchange) = exchange {
                    let _ = tx.send(exchange(start, budget));
                    return;
                }
                let _ = tx.send(http_fetch(&url, https_only, start, budget));
            })
            .map_err(|e| format!("transport: cannot start the fetch thread: {e}"))?;
        match rx.recv_timeout(budget.saturating_sub(start.elapsed())) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err("deadline: revocation list not received in time".into())
            }
            // The worker dropped the sender without a result: it panicked.
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("transport: the fetch thread panicked".into())
            }
        }
    }
}

/// The pure half of the fetch: check the HTTP `status`, read `body` and parse it.
///
/// A status outside 200..=299 is `http-status:` and the body is not read. The body is read in
/// 16 KiB chunks; `deadline()` (true once the overall time budget is spent) is consulted before
/// every read, so a trickling body ends in `deadline:`; more than [`MAX_BODY`] bytes in total is
/// `too-large:` (exactly `MAX_BODY` is accepted); a read error is `transport:`; a body that is
/// not a valid status document, including a truncated one, is `parse:`. A single read that
/// blocks cannot be interrupted here: the HTTP client's own total timeout bounds that.
pub(crate) fn read_status_body(
    status: u16,
    mut body: impl std::io::Read,
    deadline: impl Fn() -> bool,
) -> Result<RevocationList, String> {
    if !(200..300).contains(&status) {
        return Err(format!(
            "http-status: revocation list request returned {status}"
        ));
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; CHUNK];
    loop {
        if deadline() {
            return Err("deadline: revocation list not received in time".into());
        }
        let n = match body.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if is_timeout_io(&e) => {
                return Err(format!("deadline: reading the body timed out: {e}"));
            }
            Err(e) => return Err(format!("transport: reading the body failed: {e}")),
        };
        if buf.len() as u64 + n as u64 > MAX_BODY {
            return Err("too-large: revocation list exceeds the size cap".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    RevocationList::parse(&buf).map_err(|e| format!("parse: {e}"))
}

/// True for a body read error that is a timeout: `TimedOut`, or a wrapped reqwest timeout.
pub(crate) fn is_timeout_io(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::TimedOut
        || e.get_ref()
            .and_then(|inner| inner.downcast_ref::<reqwest::Error>())
            .is_some_and(reqwest::Error::is_timeout)
}

fn normalise(serial: &str) -> String {
    let s = serial.trim().to_ascii_lowercase();
    let t = s.trim_start_matches('0');
    if t.is_empty() { "0".into() } else { t.into() }
}

/// Where a fresh list comes from. Production uses [`HttpRevocationSource`].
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
            // The list is stamped with the pre-fetch reading; it must still be fresh by the
            // post-fetch clock (a forward clock step during the fetch can age it past 24 h).
            // A list already stale is neither returned nor stored: fail closed. A backward step
            // during the fetch (after < before) means the list is not old: it is kept.
            Ok(_) if after.duration_since(before).is_ok_and(|age| age >= MAX_AGE) => {
                st.list = None;
                st.failed_at = Some(after);
                Err(no_fresh(
                    "fetched revocation list is already stale by the clock",
                ))
            }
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
