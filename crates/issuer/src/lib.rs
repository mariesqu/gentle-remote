//! Production relay token issuer (ES256 signing, JWKS, token minting, rotation).
//!
//! Chosen at the 0B relay-identity spike: the unmodified Orca relay trusts our own issuer through a
//! static JWKS. The issuer mints tokens with exactly the claims the pinned relay verifier reads
//! (`iss`, `aud` = `orca-relay`, `sub`, `prof`, `org?`, `relayHostId`, `purpose` = `host-control`,
//! `iat`, `exp`).
//!
//! # Key storage
//! Keys live in one JSON file that must be owner-only (`0600`), owned by the current user and not a
//! symlink; anything else is refused at load time. Moving the signing key into the macOS Keychain
//! (or an HSM/KMS on the relay host) is a documented follow-up; the file backend is the only one
//! implemented. The file never leaves the issuer host.
//!
//! # Rotation
//! `rotate` adds a new key that is published in the JWKS immediately but only used for signing
//! after `activate_delay` (default [`DEFAULT_ACTIVATE_DELAY_SECS`], longer than the relay's JWKS
//! cache), so the relay can learn the key before any token carries its `kid`. The previous key stays
//! in the JWKS until every token it could have signed has expired (plus the relay's expiry grace and
//! JWKS cache age, see [`RETIRE_GRACE_SECS`]) and is then pruned.
//!
//! `keygen` and `rotate` hold an advisory `flock` on `<key file>.lock` for their whole
//! read-modify-write (a second one waits up to 10 s, then fails with [`IssuerError::LockBusy`]) and
//! replace the key file atomically (temp file, fsync, rename or hard link, directory fsync). `rotate`
//! refuses, changing nothing, when no key can sign at the given time (typically the clock stepped
//! back behind the key file): pruning would otherwise drop the key that is really signing.
//! `serve` logs why a `/jwks.json` request failed (never key material) and re-parses the key file
//! only when its inode, size or mtime changed.
//!
//! All time inputs are explicit Unix seconds so behaviour is deterministic under test.

mod enrol;
pub mod mint_auth;
mod server;
mod store;

use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub use enrol::{EnrolCache, EnrolStatus, Enrolment, MAX_ENROL_FILE_BYTES};
pub use server::{DRAIN_TIMEOUT, LogSink, serve, serve_with_drain, serve_with_mint};
pub use store::{KeyStore, Rotation};

/// `aud` claim the pinned relay requires.
pub const AUDIENCE: &str = "orca-relay";
/// `purpose` claim of a host-control token.
pub const PURPOSE: &str = "host-control";
/// Default token lifetime (the relay's `relayTokenTtlMs`).
pub const DEFAULT_TTL_SECS: u64 = 300;
/// Longest token lifetime this issuer will mint.
pub const MAX_TTL_SECS: u64 = 600;
/// The relay caches the JWKS for up to 10 minutes; wait longer than that before signing with a key.
pub const DEFAULT_ACTIVATE_DELAY_SECS: u64 = 900;
/// A rotated-out key stays published for max token lifetime + the relay's 60 s expiry grace +
/// the 10 minute JWKS cache.
pub const RETIRE_GRACE_SECS: u64 = MAX_TTL_SECS + 60 + 600;

/// "1 MiB" for a whole number of MiB, otherwise "N bytes".
fn limit_text(n: &u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if *n > 0 && n.is_multiple_of(MIB) {
        format!("{} MiB", n / MIB)
    } else {
        format!("{n} bytes")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IssuerError {
    #[error("key file {0} already exists; refusing to overwrite key material")]
    AlreadyExists(String),
    #[error("key file {path} has mode {mode:o}; it must be owner-only (0600)")]
    InsecurePermissions { path: String, mode: u32 },
    #[error("key file {0} is not owned by the current user")]
    WrongOwner(String),
    #[error("key file {0} is not a regular file")]
    NotRegularFile(String),
    #[error(
        "enrolment file {} is too large (over {}); remove revoked records with `prune`",
        .0,
        limit_text(.1)
    )]
    EnrolTooLarge(String, u64),
    #[error("enrolment file would exceed {}; remove revoked records", limit_text(.0))]
    EnrolFull(u64),
    #[error("key file is corrupt or unsupported: {0}")]
    Corrupt(&'static str),
    #[error(
        "refusing to rotate: the clock ({now}) is behind the key file (a key is valid from {key_valid_from}); fix the clock and retry"
    )]
    ClockBehindKeyFile { now: u64, key_valid_from: u64 },
    #[error("key file {0} is locked by another issuer command; try again")]
    LockBusy(String),
    #[error("no signing key is active at this time")]
    NoActiveKey,
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    #[error("i/o error on {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("system randomness unavailable")]
    Random,
}

/// Identity a token is minted for. `relay_host_id` must equal the host's own id
/// (`base64url(sha256(hostPublicKey))[..16]`); the relay checks that binding.
#[derive(Debug, Clone)]
pub struct MintRequest {
    pub sub: String,
    pub prof: String,
    pub org: Option<String>,
    pub relay_host_id: String,
}

pub(crate) struct SigningEntry {
    pub kid: String,
    pub key: SigningKey,
    pub not_before: u64,
    pub retire_after: Option<u64>,
}

/// The public half of one key, enough to publish it. Holds no private material.
pub(crate) struct PublicKey {
    kid: String,
    x: String,
    y: String,
    retire_after: Option<u64>,
}

impl PublicKey {
    pub(crate) fn new(key: &SigningKey, kid: String, retire_after: Option<u64>) -> Self {
        let (x, y) = public_xy(key);
        Self {
            kid,
            x,
            y,
            retire_after,
        }
    }
}

/// What `GET /jwks.json` serves: public keys only, so it can be cached without keeping secrets.
pub(crate) struct PublicKeys(pub(crate) Vec<PublicKey>);

impl PublicKeys {
    /// Keys published at `now`: the active key, pending keys and not-yet-retired previous keys.
    pub(crate) fn jwks(&self, now: u64) -> Value {
        let keys: Vec<Value> = self
            .0
            .iter()
            .filter(|k| k.retire_after.is_none_or(|r| r > now))
            .map(|k| {
                json!({ "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": k.kid, "x": k.x, "y": k.y })
            })
            .collect();
        json!({ "keys": keys })
    }
}

/// Loaded key set. `Debug` prints key ids only.
pub struct Issuer {
    pub(crate) issuer: String,
    pub(crate) keys: Vec<SigningEntry>,
}

impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<&str> = self.keys.iter().map(|k| k.kid.as_str()).collect();
        f.debug_struct("Issuer")
            .field("issuer", &self.issuer)
            .field("kids", &kids)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct Header<'a> {
    alg: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    aud: &'static str,
    sub: &'a str,
    prof: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    org: Option<&'a str>,
    #[serde(rename = "relayHostId")]
    relay_host_id: &'a str,
    purpose: &'a str,
    iat: u64,
    exp: u64,
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// RFC 7638 thumbprint of an EC P-256 public key; used as `kid`.
pub(crate) fn kid_for(key: &SigningKey) -> String {
    let (x, y) = public_xy(key);
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    b64(&Sha256::digest(canonical.as_bytes()))
}

fn public_xy(key: &SigningKey) -> (String, String) {
    let point = key.verifying_key().to_sec1_point(false);
    (
        b64(point.x().expect("uncompressed point has x")),
        b64(point.y().expect("uncompressed point has y")),
    )
}

impl Issuer {
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    fn active(&self, now: u64) -> Option<&SigningEntry> {
        self.keys
            .iter()
            .filter(|k| k.not_before <= now && k.retire_after.is_none_or(|r| r > now))
            .max_by_key(|k| k.not_before)
    }

    /// `kid` of the key that signs at `now`.
    pub fn active_kid(&self, now: u64) -> Result<String, IssuerError> {
        self.active(now)
            .map(|k| k.kid.clone())
            .ok_or(IssuerError::NoActiveKey)
    }

    /// Public keys published at `now`: the active key, pending keys and not-yet-retired previous keys.
    pub fn jwks(&self, now: u64) -> Value {
        PublicKeys(
            self.keys
                .iter()
                .map(|k| PublicKey::new(&k.key, k.kid.clone(), k.retire_after))
                .collect(),
        )
        .jwks(now)
    }

    /// Mints a host-control token valid for `ttl_secs` from `now`.
    pub fn mint(&self, req: &MintRequest, ttl_secs: u64, now: u64) -> Result<String, IssuerError> {
        self.sign(req, PURPOSE, ttl_secs, now)
    }

    /// Test helper: a token that is validly signed by a published key but carries another `purpose`,
    /// so a relay negative isolates the purpose check. Not reachable from the binary.
    #[cfg(feature = "test-helpers")]
    pub fn mint_with_purpose(
        &self,
        req: &MintRequest,
        purpose: &str,
        ttl_secs: u64,
        now: u64,
    ) -> Result<String, IssuerError> {
        self.sign(req, purpose, ttl_secs, now)
    }

    fn sign(
        &self,
        req: &MintRequest,
        purpose: &str,
        ttl_secs: u64,
        now: u64,
    ) -> Result<String, IssuerError> {
        if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
            return Err(IssuerError::InvalidRequest("ttl must be 1..=600 seconds"));
        }
        let bad = |s: &str| s.is_empty() || s.len() > 256;
        if bad(&req.sub)
            || bad(&req.prof)
            || bad(&req.relay_host_id)
            || req.org.as_deref().is_some_and(bad)
        {
            return Err(IssuerError::InvalidRequest(
                "sub, prof, org and relayHostId must be 1..=256 bytes",
            ));
        }
        let entry = self.active(now).ok_or(IssuerError::NoActiveKey)?;
        let header = serde_json::to_vec(&Header {
            alg: "ES256",
            kid: &entry.kid,
        })
        .expect("header serializes");
        let claims = serde_json::to_vec(&Claims {
            iss: &self.issuer,
            aud: AUDIENCE,
            sub: &req.sub,
            prof: &req.prof,
            org: req.org.as_deref(),
            relay_host_id: &req.relay_host_id,
            purpose,
            iat: now,
            exp: now + ttl_secs,
        })
        .expect("claims serialize");
        let signing_input = format!("{}.{}", b64(&header), b64(&claims));
        let sig: Signature = entry.key.sign(signing_input.as_bytes());
        Ok(format!("{signing_input}.{}", b64(&sig.to_bytes())))
    }
}
