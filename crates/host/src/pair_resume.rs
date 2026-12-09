//! The relay resume credential minted when a pairing activates (T45). The relay stores only its
//! hash; the phone gets the token inside the sealed activation reply. It is never logged.
use std::{fmt, future::Future};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_relay::InstallError;
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 32 random bytes as unpadded base64url: the form the relay accepts as a connect credential.
pub struct ResumeToken(Zeroizing<String>);

impl ResumeToken {
    pub fn mint() -> Result<Self, Cause> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes).map_err(|_| Cause::Randomness)?;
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

/// Why no resume credential was installed. Each text is static: it names no token, peer or
/// relay text, and a relay error code only when the relay crate knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// This pairing has no relay device or approval-key fingerprint to record.
    NoDevice,
    /// The host-side relay device list could not be written.
    NotRecorded,
    Randomness,
    Install(InstallError),
}

impl Cause {
    pub fn text(self) -> &'static str {
        match self {
            Self::NoDevice => "no relay device",
            Self::NotRecorded => "device record could not be saved",
            Self::Randomness => "randomness unavailable",
            Self::Install(InstallError::Timeout) => "timed out",
            Self::Install(InstallError::Closed) => "relay control closed",
            Self::Install(InstallError::Refused(None)) => "relay refused",
            Self::Install(InstallError::Refused(Some(code))) => match code {
                "invalid_relay_basis" => "relay refused: invalid_relay_basis",
                "invalid_direct_authorization" => "relay refused: invalid_direct_authorization",
                "current_hash_mismatch" => "relay refused: current_hash_mismatch",
                "rate_limit_exceeded" => "relay refused: rate_limit_exceeded",
                "authorization_expired" => "relay refused: authorization_expired",
                "database_transient" => "relay refused: database_transient",
                "control_operation_failed" => "relay refused: control_operation_failed",
                "unknown_control_message" => "relay refused: unknown_control_message",
                _ => "relay refused",
            },
        }
    }
}

/// Mint a token and have `install` store its hash. The token is returned only when the relay
/// accepted the hash.
pub async fn provision<F: Future<Output = Result<(), Cause>>>(
    install: impl FnOnce(String) -> F,
) -> Result<ResumeToken, Cause> {
    let token = ResumeToken::mint()?;
    install(token.hash()).await?;
    Ok(token)
}

/// The sealed activation result as bytes. `resume_token` is provisional (PROTOCOL.md) and is
/// left out when no relay credential was installed, so the phone knows reconnecting is
/// unavailable. The token goes straight from its own zeroizing buffer into this zeroizing
/// buffer, which is allocated large enough never to grow (growing would leave an unzeroed
/// copy); no `Value` or `String` holds it. Base64url needs no JSON escaping.
pub fn activation_bytes(
    counter: u64,
    digest: &str,
    token: Option<&ResumeToken>,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(512));
    let head = json!({"counter": counter, "digest": digest});
    out.extend_from_slice(br#"{"result":{"status":"activated","head":"#);
    out.extend_from_slice(head.to_string().as_bytes());
    if let Some(token) = token {
        out.extend_from_slice(br#","resume_token":""#);
        out.extend_from_slice(token.expose().as_bytes());
        out.push(b'"');
    }
    out.extend_from_slice(b"}}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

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
        let bytes = activation_bytes(7, &"ab".repeat(32), Some(&token));
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"result":{"status":"activated","head":{"counter":7,"digest":"ab".repeat(32)},
                             "resume_token":token.expose()}})
        );
        // The buffer never grew, so no unzeroed earlier copy of the token exists.
        assert_eq!(bytes.capacity(), 512);
    }

    #[tokio::test]
    async fn a_refused_install_yields_no_token_and_a_frame_without_the_field() {
        let refused = provision(|_| std::future::ready(Err(Cause::Install(InstallError::Closed))))
            .await
            .map(|_| ());
        assert_eq!(refused, Err(Cause::Install(InstallError::Closed)));
        assert_eq!(
            serde_json::from_slice::<Value>(&activation_bytes(7, "d", None)).unwrap(),
            json!({"result":{"status":"activated","head":{"counter":7,"digest":"d"}}})
        );
    }

    #[test]
    fn the_token_never_appears_in_debug_output() {
        let token = ResumeToken::mint().unwrap();
        let shown = format!("{token:?} {:#?}", Some(&token));
        assert!(!shown.contains(token.expose()) && !shown.contains(&token.hash()));
    }

    #[test]
    fn every_cause_has_a_static_text_that_never_echoes_unknown_relay_text() {
        let texts = [
            (Cause::Install(InstallError::Timeout), "timed out"),
            (Cause::Install(InstallError::Closed), "relay control closed"),
            (Cause::Install(InstallError::Refused(None)), "relay refused"),
            (
                Cause::Install(InstallError::Refused(Some("invalid_direct_authorization"))),
                "relay refused: invalid_direct_authorization",
            ),
            (Cause::NoDevice, "no relay device"),
            (Cause::NotRecorded, "device record could not be saved"),
        ];
        for (cause, text) in texts {
            assert_eq!(cause.text(), text);
        }
        assert_eq!(
            Cause::Install(InstallError::Refused(Some("surprise"))).text(),
            "relay refused"
        );
    }
}
