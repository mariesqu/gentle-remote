//! Verifier for signed mint requests (ADR-0025), with no HTTP types and an injectable clock.
//!
//! A request carries a key id, a Unix timestamp, a nonce and an ECDSA P-256 signature over
//! [`canonical_message`]. [`MintGate::admit`] is the whole decision: authenticate, then spend the
//! nonce, then rate limit, so only a request that proves a valid key can fill the nonce cache or
//! use up a host's bucket. Rate limited requests never store their nonce, and a replay never spends
//! a token. Buckets and nonce expiry run on a monotonic clock ([`MonoClock`], whole seconds) so a
//! wall clock step cannot lock anyone out; the wall clock is used only for the skew check. Every failure is one of three opaque [`MintError`]s; the caller maps
//! them to a static 401, 429 or 500 and never says why.
use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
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
/// Most nonces one key can hold: what its bucket can admit within [`NONCE_TTL_SECS`].
pub const NONCE_PER_KEY_CAP: usize =
    HOST_BURST as usize + (NONCE_TTL_SECS / HOST_REFILL_SECS) as usize + 1;
pub const NONCE_MIN_BYTES: usize = 16;
pub const NONCE_MAX_BYTES: usize = 32;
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
    /// 429: a rate limit or the nonce cache is full.
    RateLimited,
    /// 500: stored data is unusable. The caller logs the cause itself.
    Internal,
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

/// Remembers nonces for a bounded time and number. A live nonce is never evicted: a full cache
/// refuses new ones instead, which would otherwise open a replay window.
pub struct NonceCache {
    seen: HashMap<(String, Vec<u8>), u64>,
    order: VecDeque<((String, Vec<u8>), u64)>,
    per_key: HashMap<String, usize>,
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
            seen: HashMap::new(),
            order: VecDeque::new(),
            per_key: HashMap::new(),
            cap,
            per_key_cap,
            ttl: ttl_secs,
        }
    }

    fn expire(&mut self, now: u64) {
        while let Some((_, expires)) = self.order.front() {
            if *expires > now {
                break;
            }
            if let Some(((keyid, nonce), _)) = self.order.pop_front() {
                if let Some(n) = self.per_key.get_mut(&keyid) {
                    *n -= 1;
                    if *n == 0 {
                        self.per_key.remove(&keyid);
                    }
                }
                self.seen.remove(&(keyid, nonce));
            }
        }
    }

    /// `Unauthorized` if `(keyid, nonce)` is still remembered; stores nothing.
    pub fn check_unseen(&mut self, keyid: &str, nonce: &[u8], now: u64) -> Result<(), MintError> {
        self.expire(now);
        if self.seen.contains_key(&(keyid.to_owned(), nonce.to_vec())) {
            return Err(MintError::Unauthorized);
        }
        Ok(())
    }

    /// Records `(keyid, nonce)` at `now`. A repeat that is still remembered is `Unauthorized`; a
    /// full cache, or a key already holding its share, is `RateLimited`.
    pub fn insert(&mut self, keyid: &str, nonce: &[u8], now: u64) -> Result<(), MintError> {
        self.check_unseen(keyid, nonce, now)?;
        let held = self.per_key.get(keyid).copied().unwrap_or(0);
        if self.seen.len() >= self.cap || held >= self.per_key_cap {
            return Err(MintError::RateLimited);
        }
        let k = (keyid.to_owned(), nonce.to_vec());
        *self.per_key.entry(keyid.to_owned()).or_insert(0) += 1;
        let expires = now.saturating_add(self.ttl);
        self.seen.insert(k.clone(), expires);
        self.order.push_back((k, expires));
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
        if bucket.tokens == 0 || global.tokens == 0 {
            return Err(MintError::RateLimited);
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

/// Authentication, replay protection and rate limiting in the one order that is safe.
#[derive(Default)]
pub struct MintGate {
    nonces: NonceCache,
    limits: RateLimiter,
}

impl MintGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Admits one request at wall time `now` (skew check only) and monotonic second `mono`
    /// (nonces and buckets). Order: authenticate, nonce not already seen, host bucket, global
    /// bucket, store the nonce. The caller holds the gate behind a lock and mints a token for the
    /// returned record only.
    pub fn admit<'a>(
        &mut self,
        h: &SignedHeaders,
        body: &[u8],
        enrolments: &'a [Enrolment],
        now: u64,
        mono: u64,
    ) -> Result<&'a Enrolment, MintError> {
        let e = authenticate(h, body, enrolments, now)?;
        self.nonces.check_unseen(&h.keyid, &h.nonce, mono)?;
        self.limits.check(&e.relay_host_id, mono)?;
        self.nonces.insert(&h.keyid, &h.nonce, mono)?;
        Ok(e)
    }
}
