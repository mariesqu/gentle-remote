//! Host key identity and the token provider seam.
use std::{fmt, future::Future, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_e2ee::{HostKeys, StaticHostKey, Zeroizing, relay_host_id};

/// The host's long-lived NaCl box key. `Debug` shows the relay host id only.
pub struct HostIdentity {
    public: [u8; 32],
    keys: Box<dyn HostKeys + Send + Sync>,
    relay_host_id: String,
}

impl HostIdentity {
    pub fn from_secret(secret: [u8; 32]) -> Self {
        Self::from_keys(StaticHostKey::from_secret(Zeroizing::new(secret)))
    }

    pub fn from_keys(keys: impl HostKeys + Send + Sync + 'static) -> Self {
        let public = keys.public_key();
        let relay_host_id = relay_host_id(&public);
        Self {
            public,
            keys: Box::new(keys),
            relay_host_id,
        }
    }

    pub fn generate() -> Self {
        let mut s = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *s).expect("system randomness");
        Self::from_keys(StaticHostKey::from_secret(s))
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    pub(crate) fn keys(&self) -> &(dyn HostKeys + Send + Sync) {
        self.keys.as_ref()
    }

    /// `base64url(sha256(publicKey))[..16]`, the id the relay binds tokens to.
    pub fn relay_host_id(&self) -> &str {
        &self.relay_host_id
    }
}

impl HostKeys for HostIdentity {
    fn public_key(&self) -> [u8; 32] {
        self.public
    }

    fn shared_key(
        &self,
        client_public_key: &[u8; 32],
    ) -> Result<gentle_remote_e2ee::SharedKey, gentle_remote_e2ee::Error> {
        self.keys.shared_key(client_public_key)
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
    /// Issued-at, Unix seconds, when the token carries one.
    pub iat: Option<u64>,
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
            iat: v.get("iat").and_then(serde_json::Value::as_u64),
        })
    }

    /// The token's full lifetime: `exp - iat` when `iat` is present, otherwise the time left at
    /// `now_secs` (the moment the token was received, so approximately its lifetime).
    pub fn lifetime(&self, now_secs: u64) -> Duration {
        Duration::from_secs(match self.iat {
            Some(iat) => self.exp.saturating_sub(iat),
            None => self.exp.saturating_sub(now_secs),
        })
    }

    /// Which basis [`Self::lifetime`] uses, for log fields.
    pub fn lifetime_basis(&self) -> &'static str {
        if self.iat.is_some() {
            "exp-minus-iat"
        } else {
            "remaining-at-issue"
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn token(claims: &serde_json::Value) -> String {
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        format!("h.{p}.s")
    }

    #[test]
    fn lifetime_is_exp_minus_iat_when_iat_is_present() {
        let t = TokenIdentity::parse(&token(
            &serde_json::json!({"sub":"u","prof":"p","exp":1_000,"iat":400}),
        ))
        .unwrap();
        // the time already elapsed does not matter
        assert_eq!(t.lifetime(990), Duration::from_secs(600));
        assert_eq!(t.lifetime_basis(), "exp-minus-iat");
    }

    #[test]
    fn lifetime_without_iat_is_the_time_left_at_issue() {
        let t = TokenIdentity::parse(&token(
            &serde_json::json!({"sub":"u","prof":"p","exp":1_000}),
        ))
        .unwrap();
        assert_eq!(t.iat, None);
        assert_eq!(t.lifetime(940), Duration::from_secs(60));
        assert_eq!(t.lifetime(2_000), Duration::ZERO);
        assert_eq!(t.lifetime_basis(), "remaining-at-issue");
    }
}
