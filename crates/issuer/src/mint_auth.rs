//! Verifier for signed mint requests (ADR-0025), with no HTTP types and an injectable clock.
//!
//! A request carries a key id, a Unix timestamp, a nonce and an ECDSA P-256 signature over
//! [`canonical_message`]. [`MintGate::admit`] is the whole decision: authenticate, then spend the
//! nonce, then rate limit, so only a request that proves a valid key can fill the nonce cache or
//! use up a host's bucket. Rate limited requests never store their nonce, and a replay or a full
//! nonce cache never spends a token. Buckets run on a monotonic clock ([`MonoClock`]) so a wall
//! clock step cannot lock anyone out; the wall clock judges timestamps, and also keeps a nonce
//! alive while its timestamp could still pass the skew check (see [`NonceCache`]). Every failure is one of three opaque [`MintError`]s; the caller maps
//! them to a static 401, 429 or 500 and never says why.
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroUsize,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use sha2::{Digest, Sha256};

use crate::{EnrolStatus, Enrolment};

/// First field of the signed message; separates this protocol from any other use of the key.
pub const DOMAIN: &str = "gentle-remote/v1/mint";
pub const METHOD: &str = "POST";
pub const PATH: &str = "/v1/issuer/mint";
/// Accepted distance between the request timestamp and the issuer's clock, either way.
pub const SKEW_SECS: u64 = 60;
/// A nonce is remembered for the whole window in which its timestamp could still be accepted.
pub const NONCE_TTL_SECS: u64 = 2 * SKEW_SECS + 30;
pub const NONCE_CACHE_CAP: usize = 8192;
/// What the caller logs, once per throttle window, on [`MintError::CacheFull`]. Static: no key ids
/// or header values.
pub const CACHE_FULL_LOG: &str = "mint nonce cache full; refusing";
/// Most nonces one key can hold: twice what its bucket can admit within [`NONCE_TTL_SECS`], the
/// second half being room for nonces a backward wall clock step keeps held.
pub const NONCE_PER_KEY_CAP: usize =
    2 * (HOST_BURST as usize + (NONCE_TTL_SECS / HOST_REFILL_SECS) as usize + 1);
pub const NONCE_MIN_BYTES: usize = 16;
pub const NONCE_MAX_BYTES: usize = 32;
/// Mint requests handled at once (blocking work included); more are refused with a 429 before any
/// parsing, so an unauthenticated flood cannot pile up in the blocking pool.
pub const MAX_IN_FLIGHT_MINTS: NonZeroUsize = NonZeroUsize::new(32).expect("32 is not zero");
/// What the caller logs, throttled, when it refuses for [`MAX_IN_FLIGHT_MINTS`]. Static.
pub const BUSY_LOG: &str = "mint busy; refusing";
/// `Retry-After` for a full nonce cache. The cache only drains after [`NONCE_TTL_SECS`], but a host
/// that backs off that long would miss its token refresh margin (tokens last 300 s); a short wait
/// just earns another cheap 429 until room returns.
pub const CACHE_FULL_RETRY_AFTER_SECS: u64 = 30;
/// Requests with a larger body are refused (413) before any of this runs.
pub const MAX_BODY_BYTES: usize = 1024;
/// Per host: a burst of 6, then one mint per 10 s.
pub const HOST_BURST: u32 = 6;
pub const HOST_REFILL_SECS: u64 = 10;
/// All hosts together: a burst of 60, then one mint per second.
pub const GLOBAL_BURST: u32 = 60;
pub const GLOBAL_REFILL_SECS: u64 = 1;
const MAX_KEYID_LEN: usize = 64;

/// Why a request was refused. Deliberately coarse: it is all a caller may reveal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintError {
    /// 401: malformed, unknown key, revoked, stale, replayed or wrongly signed.
    Unauthorized,
    /// 429: the host's own bucket is empty.
    RateLimited,
    /// 429: the global bucket (all hosts) is empty.
    GlobalLimited,
    /// 429 as well, but the nonce cache (or one key's share) is full: the caller logs
    /// [`CACHE_FULL_LOG`], throttled, because it means a flood or a stuck wall clock.
    CacheFull,
    /// 500: stored data is unusable. The caller logs the cause itself.
    Internal,
}

impl MintError {
    /// Seconds a 429 tells the caller to wait: when what refused it can next have room. `None` for
    /// errors that are not a limit.
    pub fn retry_after_secs(self) -> Option<u64> {
        match self {
            Self::RateLimited => Some(HOST_REFILL_SECS),
            Self::GlobalLimited => Some(GLOBAL_REFILL_SECS),
            Self::CacheFull => Some(CACHE_FULL_RETRY_AFTER_SECS),
            Self::Unauthorized | Self::Internal => None,
        }
    }
}

/// `base64url(SHA-256(SEC1 uncompressed point))`: names a host credential key.
pub fn keyid_of(sec1_uncompressed: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(sec1_uncompressed))
}

/// The bytes the host signs: each field as a `u32` big-endian length then its bytes, in order
/// domain, method, path, key id, timestamp (ASCII decimal), nonce, `SHA-256(body)`.
pub fn canonical_message(keyid: &str, timestamp: u64, nonce: &[u8], body: &[u8]) -> Vec<u8> {
    let ts = timestamp.to_string();
    let digest = Sha256::digest(body);
    let fields: [&[u8]; 7] = [
        DOMAIN.as_bytes(),
        METHOD.as_bytes(),
        PATH.as_bytes(),
        keyid.as_bytes(),
        ts.as_bytes(),
        nonce,
        &digest,
    ];
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// The four request headers, parsed and range checked.
#[derive(Debug, Clone)]
pub struct SignedHeaders {
    keyid: String,
    timestamp: u64,
    nonce: Vec<u8>,
    signature: Signature,
}

impl SignedHeaders {
    /// `keyid`, decimal `timestamp`, base64url `nonce` (16..=32 bytes) and base64url compact
    /// `signature` (64 bytes, low-S). Anything else is [`MintError::Unauthorized`].
    pub fn parse(
        keyid: &str,
        timestamp: &str,
        nonce: &str,
        signature: &str,
    ) -> Result<Self, MintError> {
        let decimal = !timestamp.is_empty()
            && timestamp.len() <= 20
            && timestamp.bytes().all(|b| b.is_ascii_digit());
        let timestamp = decimal
            .then(|| timestamp.parse().ok())
            .flatten()
            .ok_or(MintError::Unauthorized)?;
        let nonce = URL_SAFE_NO_PAD
            .decode(nonce)
            .ok()
            .filter(|n| (NONCE_MIN_BYTES..=NONCE_MAX_BYTES).contains(&n.len()))
            .ok_or(MintError::Unauthorized)?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .ok()
            .and_then(|s| Signature::from_slice(&s).ok())
            .filter(|s| s.normalize_s() == *s)
            .ok_or(MintError::Unauthorized)?;
        if keyid.is_empty() || keyid.len() > MAX_KEYID_LEN {
            return Err(MintError::Unauthorized);
        }
        Ok(Self {
            keyid: keyid.to_owned(),
            timestamp,
            nonce,
            signature,
        })
    }
}

/// Checks skew, key (known, active) and signature, in that order. Returns the enrolled record the
/// token must be minted for; nothing in the request names an identity.
pub fn authenticate<'a>(
    h: &SignedHeaders,
    body: &[u8],
    enrolments: &'a [Enrolment],
    now: u64,
) -> Result<&'a Enrolment, MintError> {
    if h.timestamp.abs_diff(now) > SKEW_SECS {
        return Err(MintError::Unauthorized);
    }
    let e = enrolments
        .iter()
        .find(|e| e.keyid == h.keyid && e.status == EnrolStatus::Active)
        .ok_or(MintError::Unauthorized)?;
    let key = URL_SAFE_NO_PAD
        .decode(&e.pubkey)
        .ok()
        .and_then(|raw| VerifyingKey::from_sec1_bytes(&raw).ok())
        .ok_or(MintError::Internal)?;
    key.verify(
        &canonical_message(&h.keyid, h.timestamp, &h.nonce, body),
        &h.signature,
    )
    .map_err(|_| MintError::Unauthorized)?;
    Ok(e)
}

/// Both clocks at one instant: `mono` (whole monotonic seconds) times nonce lifetimes and buckets,
/// `wall` (Unix seconds) judges request timestamps.
#[derive(Debug, Clone, Copy)]
pub struct Stamp {
    pub mono: u64,
    pub wall: u64,
}

/// Remembers nonces for a bounded time and number. A live nonce is never evicted: a full cache
/// refuses new ones instead, which would otherwise open a replay window.
///
/// A nonce is kept until BOTH its monotonic TTL has passed and the wall clock is beyond its
/// request timestamp plus [`SKEW_SECS`], because a wall clock stepped back can make an old
/// timestamp acceptable again. A nonce kept that long still counts toward the global and per-key
/// caps, so a full cache refuses ([`MintError::CacheFull`]) until the wall clock catches up;
/// memory stays bounded. Each entry expires on its own two conditions, not in insertion order, so
/// one held entry never holds the newer ones behind it. Expiry is a full scan of the (at most
/// [`NONCE_CACHE_CAP`]) entries, run at most once per distinct `(mono, wall)` second pair, which
/// is about once a second under real clocks; between scans nothing is dropped early.
///
/// Forgetting a nonce must not make its request valid again if the wall clock later steps back,
/// so discarding an entry raises its key's timestamp floor to that request's timestamp, and a
/// request at or below the floor is `Unauthorized` (fail safe: a legitimate host whose clock also
/// rolled back is refused until its timestamps pass the floor). The floor map holds one `u64` per
/// key id that ever had a nonce stored. Only authenticated requests store nonces, so it is bounded
/// by the number of enrolled keys (the enrolment file is capped at 1 MiB, about 2,600 records, so
/// roughly 130 KB). A floor is never dropped: dropping one would reopen the replay window the
/// next time the clock steps back. A restart clears the floors along with the nonces.
pub struct NonceCache {
    seen: HashSet<(String, Vec<u8>)>,
    /// `(id, monotonic expiry, request timestamp)`; the timestamp passes skew until `+ SKEW_SECS`.
    entries: Vec<((String, Vec<u8>), u64, u64)>,
    per_key: HashMap<String, usize>,
    /// Per key: no request at or below this timestamp is admitted again.
    floors: HashMap<String, u64>,
    scanned: Option<(u64, u64)>,
    cap: usize,
    per_key_cap: usize,
    ttl: u64,
}

impl Default for NonceCache {
    fn default() -> Self {
        Self::new(NONCE_CACHE_CAP, NONCE_PER_KEY_CAP, NONCE_TTL_SECS)
    }
}

impl NonceCache {
    pub fn new(cap: usize, per_key_cap: usize, ttl_secs: u64) -> Self {
        Self {
            seen: HashSet::new(),
            entries: Vec::new(),
            per_key: HashMap::new(),
            floors: HashMap::new(),
            scanned: None,
            cap,
            per_key_cap,
            ttl: ttl_secs,
        }
    }

    fn expire(&mut self, at: Stamp) {
        if self.scanned == Some((at.mono, at.wall)) {
            return;
        }
        self.scanned = Some((at.mono, at.wall));
        let (seen, per_key, floors) = (&mut self.seen, &mut self.per_key, &mut self.floors);
        self.entries.retain(|((keyid, nonce), mono_exp, ts)| {
            if *mono_exp > at.mono || ts.saturating_add(SKEW_SECS) >= at.wall {
                return true;
            }
            floors
                .entry(keyid.clone())
                .and_modify(|f| *f = (*f).max(*ts))
                .or_insert(*ts);
            if let Some(n) = per_key.get_mut(keyid) {
                *n -= 1;
                if *n == 0 {
                    per_key.remove(keyid);
                }
            }
            seen.remove(&(keyid.clone(), nonce.clone()));
            false
        });
    }

    /// `Unauthorized` if `(keyid, nonce)` is still remembered; stores nothing.
    pub fn check_unseen(&mut self, keyid: &str, nonce: &[u8], at: Stamp) -> Result<(), MintError> {
        self.expire(at);
        if self.seen.contains(&(keyid.to_owned(), nonce.to_vec())) {
            return Err(MintError::Unauthorized);
        }
        Ok(())
    }

    /// [`Self::check_unseen`] plus the key's timestamp floor: `Unauthorized` for a request whose
    /// `timestamp` is at or below it, because the nonces that would have caught it are gone.
    pub fn check_fresh(
        &mut self,
        keyid: &str,
        nonce: &[u8],
        timestamp: u64,
        at: Stamp,
    ) -> Result<(), MintError> {
        self.check_unseen(keyid, nonce, at)?;
        if self.floors.get(keyid).is_some_and(|f| timestamp <= *f) {
            return Err(MintError::Unauthorized);
        }
        Ok(())
    }

    /// How many keys have a timestamp floor (at most one per key id that stored a nonce).
    pub fn floors_tracked(&self) -> usize {
        self.floors.len()
    }

    /// `CacheFull` if the cache, or `keyid`'s share of it, is full; stores nothing.
    pub fn has_room(&mut self, keyid: &str, at: Stamp) -> Result<(), MintError> {
        self.expire(at);
        let held = self.per_key.get(keyid).copied().unwrap_or(0);
        if self.seen.len() >= self.cap || held >= self.per_key_cap {
            return Err(MintError::CacheFull);
        }
        Ok(())
    }

    /// Records `(keyid, nonce)` for a request stamped `timestamp`. A repeat that is still
    /// remembered is `Unauthorized`; a full cache, or a key already holding its share, is
    /// `CacheFull`.
    pub fn insert(
        &mut self,
        keyid: &str,
        nonce: &[u8],
        at: Stamp,
        timestamp: u64,
    ) -> Result<(), MintError> {
        self.check_fresh(keyid, nonce, timestamp, at)?;
        self.has_room(keyid, at)?;
        let k = (keyid.to_owned(), nonce.to_vec());
        *self.per_key.entry(keyid.to_owned()).or_insert(0) += 1;
        self.seen.insert(k.clone());
        self.entries
            .push((k, at.mono.saturating_add(self.ttl), timestamp));
        Ok(())
    }
}

struct Bucket {
    burst: u32,
    refill_secs: u64,
    tokens: u32,
    last: u64,
}

impl Bucket {
    fn new(burst: u32, refill_secs: u64, now: u64) -> Self {
        Self {
            burst,
            refill_secs,
            tokens: burst,
            last: now,
        }
    }

    /// Refills (at most to the burst), without spending. A clock that stepped back refills nothing.
    fn refill(&mut self, now: u64) {
        let gained = now.saturating_sub(self.last) / self.refill_secs;
        let tokens = u64::from(self.tokens).saturating_add(gained);
        if tokens >= u64::from(self.burst) {
            self.tokens = self.burst;
            self.last = self.last.max(now);
        } else {
            self.tokens = tokens as u32;
            self.last += gained * self.refill_secs;
        }
    }
}

/// A per-host bucket and a global one. The host map only gains entries for authenticated hosts, so
/// it is bounded by the number of enrolments.
pub struct RateLimiter {
    global: Option<Bucket>,
    hosts: HashMap<String, Bucket>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            global: None,
            hosts: HashMap::new(),
        }
    }

    /// Tokens `host` had after its last check; `None` if it never made one.
    pub fn tokens(&self, host: &str) -> Option<u32> {
        self.hosts.get(host).map(|b| b.tokens)
    }

    /// Spends one token for `host` and one global token. A host that is over its own limit does not
    /// spend a global token.
    pub fn check(&mut self, host: &str, now: u64) -> Result<(), MintError> {
        let global = self
            .global
            .get_or_insert_with(|| Bucket::new(GLOBAL_BURST, GLOBAL_REFILL_SECS, now));
        let bucket = self
            .hosts
            .entry(host.to_owned())
            .or_insert_with(|| Bucket::new(HOST_BURST, HOST_REFILL_SECS, now));
        bucket.refill(now);
        global.refill(now);
        if bucket.tokens == 0 {
            return Err(MintError::RateLimited);
        }
        if global.tokens == 0 {
            return Err(MintError::GlobalLimited);
        }
        bucket.tokens -= 1;
        global.tokens -= 1;
        Ok(())
    }
}

/// Whole seconds since the clock was created, from the monotonic clock: it never steps back.
pub struct MonoClock(Instant);

impl Default for MonoClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonoClock {
    pub fn new() -> Self {
        Self(Instant::now())
    }

    pub fn secs(&self) -> u64 {
        self.0.elapsed().as_secs()
    }
}

/// The two clocks a gate reads. A gate owns its source, so a caller cannot hand it the wrong clock.
pub trait Clocks {
    /// Unix seconds; may step either way.
    fn wall(&self) -> u64;
    /// Monotonic seconds; never decreases.
    fn mono(&self) -> u64;
}

/// The real clocks: `SystemTime` and a [`MonoClock`] started at creation.
#[derive(Default)]
pub struct SystemClocks(MonoClock);

impl Clocks for SystemClocks {
    fn wall(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn mono(&self) -> u64 {
        self.0.secs()
    }
}

/// Authentication, replay protection and rate limiting in the one order that is safe.
pub struct MintGate<C: Clocks = SystemClocks> {
    clocks: C,
    nonces: NonceCache,
    limits: RateLimiter,
}

impl Default for MintGate {
    fn default() -> Self {
        Self::new()
    }
}

impl MintGate {
    /// A gate on the system clocks.
    pub fn new() -> Self {
        Self::with_clocks(SystemClocks::default())
    }
}

impl<C: Clocks> MintGate<C> {
    pub fn with_clocks(clocks: C) -> Self {
        Self::with_parts(clocks, NonceCache::default())
    }

    pub fn with_parts(clocks: C, nonces: NonceCache) -> Self {
        Self {
            clocks,
            nonces,
            limits: RateLimiter::new(),
        }
    }

    /// Tokens `host` has left as of its last request (no refill applied); `None` if never seen.
    pub fn host_tokens(&self, host: &str) -> Option<u32> {
        self.limits.tokens(host)
    }

    /// Admits one request, reading the gate's own clocks. Order: authenticate, nonce not already
    /// seen, cache has room, host bucket, global bucket, store the nonce, so no refusal after the
    /// signature check costs a token or a slot. The caller holds the gate behind a lock and mints
    /// a token for the returned record only.
    pub fn admit<'a>(
        &mut self,
        h: &SignedHeaders,
        body: &[u8],
        enrolments: &'a [Enrolment],
    ) -> Result<&'a Enrolment, MintError> {
        let at = Stamp {
            mono: self.clocks.mono(),
            wall: self.clocks.wall(),
        };
        let e = authenticate(h, body, enrolments, at.wall)?;
        self.nonces
            .check_fresh(&h.keyid, &h.nonce, h.timestamp, at)?;
        self.nonces.has_room(&h.keyid, at)?;
        self.limits.check(&e.relay_host_id, at.mono)?;
        self.nonces.insert(&h.keyid, &h.nonce, at, h.timestamp)?;
        Ok(e)
    }
}
