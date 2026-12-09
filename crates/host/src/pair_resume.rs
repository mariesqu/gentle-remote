//! The relay resume credential minted when a pairing activates (T45). The relay stores only its
//! hash; the phone gets the token inside the sealed activation reply. It is never logged.
use std::{fmt, future::Future};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_relay::RelayError;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 32 random bytes as unpadded base64url: the form the relay accepts as a connect credential.
pub struct ResumeToken(Zeroizing<String>);

impl ResumeToken {
    pub fn mint() -> Result<Self, &'static str> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes).map_err(|_| "randomness unavailable")?;
        Ok(Self(Zeroizing::new(URL_SAFE_NO_PAD.encode(*bytes))))
    }

    /// `newResumeTokenHash`: unpadded base64url SHA-256 of the token text.
    pub fn hash(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.0.as_bytes()))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ResumeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResumeToken(..)")
    }
}

/// Mint a token and have `install` store its hash. The token is returned only when the relay
/// accepted the hash; a refusal carries no detail because the token is never reported.
pub async fn provision<F: Future<Output = Result<(), RelayError>>>(
    install: impl FnOnce(String) -> F,
) -> Option<ResumeToken> {
    let token = ResumeToken::mint().ok()?;
    install(token.hash()).await.ok().map(|()| token)
}

/// The sealed activation result. `resume_token` is provisional (PROTOCOL.md) and is left out
/// when no relay credential was installed, so the phone knows reconnecting is unavailable.
pub fn activation_frame(counter: u64, digest: &str, token: Option<&ResumeToken>) -> Value {
    let mut result = json!({"status":"activated","head":{"counter":counter,"digest":digest}});
    if let Some(token) = token {
        result["resume_token"] = json!(token.expose());
    }
    json!({ "result": result })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_32_random_bytes_and_its_hash_is_the_relay_sha256_form() {
        let (a, b) = (ResumeToken::mint().unwrap(), ResumeToken::mint().unwrap());
        assert_ne!(a.expose(), b.expose());
        assert_eq!(a.expose().len(), 43);
        assert_eq!(URL_SAFE_NO_PAD.decode(a.expose()).unwrap().len(), 32);
        let digest = Sha256::digest(a.expose().as_bytes());
        assert_eq!(URL_SAFE_NO_PAD.decode(a.hash()).unwrap(), digest.as_slice());
        assert_eq!(a.hash().len(), 43);
    }

    #[tokio::test]
    async fn activation_carries_the_token_whose_hash_was_installed() {
        let mut installed = None;
        let token = provision(|hash| {
            installed = Some(hash);
            std::future::ready(Ok(()))
        })
        .await
        .unwrap();
        assert_eq!(installed.unwrap(), token.hash());
        let frame = activation_frame(7, &"ab".repeat(32), Some(&token));
        assert_eq!(
            frame,
            json!({"result":{"status":"activated","head":{"counter":7,"digest":"ab".repeat(32)},
                             "resume_token":token.expose()}})
        );
    }

    #[tokio::test]
    async fn a_refused_install_yields_no_token_and_a_frame_without_the_field() {
        let refused = provision(|_| std::future::ready(Err(RelayError::Protocol("x")))).await;
        assert!(refused.is_none());
        assert_eq!(
            activation_frame(7, "d", None),
            json!({"result":{"status":"activated","head":{"counter":7,"digest":"d"}}})
        );
    }

    #[test]
    fn the_token_never_appears_in_debug_output() {
        let token = ResumeToken::mint().unwrap();
        let shown = format!("{token:?} {:#?}", Some(&token));
        assert!(!shown.contains(token.expose()) && !shown.contains(&token.hash()));
    }
}
