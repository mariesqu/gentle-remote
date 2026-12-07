//! The signing trait and the software test signer.

use p256::ecdsa::Signature;

/// Why a signature was not produced. No variant carries key material.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// The presence check (passphrase, Touch ID or password) failed or was not given; no
    /// signature exists. For the passphrase signer this is also what a failed authentication
    /// of the key file looks like, because a wrong passphrase and a modified ciphertext are
    /// indistinguishable by design.
    #[error("user presence not given")]
    PresenceNotGiven,
    /// The user dismissed the presence prompt.
    #[error("signing cancelled")]
    Cancelled,
    /// A hardware signing backend (or the key in it) is not available.
    #[error("hardware signer unavailable: {0}")]
    Unavailable(String),
    /// An internal failure of the software signer (key derivation, a poisoned prompt lock).
    /// The text is a fixed description, never key material or a passphrase.
    #[error("signing key unavailable: {0}")]
    Internal(&'static str),
    /// Reading or writing the key blob failed.
    #[error("key storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The backend returned something that is not an ECDSA signature.
    #[error("backend returned a malformed signature")]
    Malformed,
    /// The key file was refused by the blob layer (missing, symlink, wide mode, wrong owner).
    #[error("key file refused: {0}")]
    KeyFile(#[from] crate::blob::BlobError),
    /// The key file is structurally invalid or inconsistent: bad magic, length, public key or
    /// header. Nothing was signed.
    #[error("key file is corrupt")]
    KeyFileCorrupt,
    /// The key file declares a version this build does not know.
    #[error("unsupported key file version {0}")]
    UnsupportedVersion(u8),
    /// The key file's KDF parameters are below the v1 minimum.
    #[error("key file KDF parameters are below the version 1 minimum")]
    WeakKdfParams,
    /// The cost meets the minimum but is not the fixed value for this format.
    #[error("unsupported key file KDF parameters for version 1")]
    UnsupportedKdfParams,
    /// The two passphrases typed at creation differ.
    #[error("the two passphrases do not match")]
    PassphraseMismatch,
    /// The passphrase is shorter than the minimum length.
    #[error("the passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")]
    PassphraseTooShort,
}

/// Minimum passphrase length in characters (ADR-0017).
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Signs registry records. Implementations must return exactly the registry's signature format.
pub trait Signer {
    /// SEC1 uncompressed P-256 public key (`0x04 || X || Y`).
    fn public_key(&self) -> [u8; 65];

    /// ECDSA P-256 over SHA-256 of `msg`, as raw big-endian `r || s`, low-S.
    ///
    /// A hardware implementation asks for the owner's presence here, once per call.
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], SignError>;
}

/// Convert a DER ECDSA signature (what `SecKeyCreateSignature` returns) to raw `r || s` and
/// normalise it to low-S.
pub fn der_to_raw_low_s(der: &[u8]) -> Result<[u8; 64], SignError> {
    let sig = Signature::from_der(der).map_err(|_| SignError::Malformed)?;
    Ok(sig.normalize_s().to_bytes().into())
}

/// An in-memory p256 key for unattended tests.
///
/// **Never for production**: it holds the private key in process memory and signs with no
/// presence check. Compiled only with the `test-support` feature, which must not be enabled
/// from `[dependencies]` and which lib.rs refuses to compile without debug assertions.
#[cfg(feature = "test-support")]
pub struct SoftwareSigner {
    key: p256::ecdsa::SigningKey,
}

#[cfg(feature = "test-support")]
impl SoftwareSigner {
    /// A fresh random key.
    pub fn generate() -> Self {
        loop {
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).expect("OS randomness");
            if let Ok(s) = Self::from_secret_bytes(&seed) {
                return s;
            }
        }
    }

    /// A key from 32 secret bytes (deterministic test vectors). Fails for zero or `>= n`.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, SignError> {
        let key = p256::ecdsa::SigningKey::from_slice(bytes).map_err(|_| SignError::Malformed)?;
        Ok(Self { key })
    }
}

#[cfg(feature = "test-support")]
impl Signer for SoftwareSigner {
    fn public_key(&self) -> [u8; 65] {
        let point = self.key.verifying_key().to_sec1_point(false);
        point
            .as_bytes()
            .try_into()
            .expect("uncompressed P-256 point is 65 bytes")
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], SignError> {
        use p256::ecdsa::signature::Signer as _;
        let sig: Signature = self.key.sign(msg);
        Ok(sig.normalize_s().to_bytes().into())
    }
}
