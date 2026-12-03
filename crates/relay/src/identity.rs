//! Host key identity and the token provider seam.
use std::{fmt, future::Future};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use crypto_box::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

/// The host's long-lived NaCl box key. `Debug` shows the relay host id only.
pub struct HostIdentity {
    public: [u8; 32],
    secret: [u8; 32],
    relay_host_id: String,
}

impl HostIdentity {
    pub fn from_secret(secret: [u8; 32]) -> Self {
        let public = *PublicKey::from(&SecretKey::from(secret)).as_bytes();
        let relay_host_id = URL_SAFE_NO_PAD.encode(Sha256::digest(public))[..16].to_owned();
        Self {
            public,
            secret,
            relay_host_id,
        }
    }

    pub fn generate() -> Self {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).expect("system randomness");
        Self::from_secret(s)
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    pub(crate) fn secret_key(&self) -> &[u8; 32] {
        &self.secret
    }

    /// `base64url(sha256(publicKey))[..16]`, the id the relay binds tokens to.
    pub fn relay_host_id(&self) -> &str {
        &self.relay_host_id
    }
}

impl fmt::Debug for HostIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostIdentity")
            .field("relay_host_id", &self.relay_host_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("token provider failed: {0}")]
pub struct TokenError(pub String);

/// Supplies a fresh relay token on every call (per dial and per refresh). Implementations typically
/// call the issuer; the client never caches a token across dials.
pub trait TokenProvider: Send + Sync + 'static {
    fn token(&self) -> impl Future<Output = Result<String, TokenError>> + Send;
}

/// Identity claims of a token, read without verifying the signature (the relay verifies it).
/// The host proof binds these, and a refresh must carry identical values.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenIdentity {
    pub sub: String,
    pub prof: String,
    pub org: Option<String>,
    /// Expiry, Unix seconds.
    pub exp: u64,
}

impl TokenIdentity {
    pub fn parse(token: &str) -> Result<Self, TokenError> {
        let bad = |m: &str| TokenError(format!("malformed token: {m}"));
        let payload = token.split('.').nth(1).ok_or_else(|| bad("not a jwt"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| bad("payload encoding"))?;
        let v: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| bad("payload json"))?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_owned);
        Ok(Self {
            sub: s("sub").ok_or_else(|| bad("missing sub"))?,
            prof: s("prof").ok_or_else(|| bad("missing prof"))?,
            org: s("org"),
            exp: v
                .get("exp")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| bad("missing exp"))?,
        })
    }

    /// Same user, profile and organization (everything but `exp`).
    pub fn same_identity(&self, other: &Self) -> bool {
        self.sub == other.sub && self.prof == other.prof && self.org == other.org
    }
}

impl fmt::Debug for TokenIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenIdentity")
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}
