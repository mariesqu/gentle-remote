//! PROVISIONAL registration types (Q5, ADR-0016). EPIC-5 fixes the wire schema and replaces this
//! module; nothing here is a wire commitment.

pub use gentle_remote_pairing::{Fingerprint, Unauthorized};

/// What a pending device may send to the registration method.
#[derive(Clone, PartialEq, Eq)]
pub enum RegistrationCall {
    /// Request a separate challenge before generating the connection key.
    ConnectionChallenge,
    /// Canonical P-256 SPKI, transcript signature and DER certificates, leaf first.
    BindConnection {
        spki_der: Vec<u8>,
        proof_der: Vec<u8>,
        chain_der: Vec<Vec<u8>>,
    },
    /// First call: ask for the single-use challenge.
    Challenge,
    /// Second call: the approval key and its attestation chain (leaf first, DER).
    Register {
        /// Must be `"ecdsa-p256"`.
        algorithm: String,
        /// DER SubjectPublicKeyInfo of the approval key.
        spki_der: Vec<u8>,
        chain_der: Vec<Vec<u8>>,
        /// The device's own, unverified name.
        label: String,
    },
}

/// Key and attestation bytes identify a device: never printed, only their sizes.
impl std::fmt::Debug for RegistrationCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Challenge => f.write_str("Challenge"),
            Self::ConnectionChallenge => f.write_str("ConnectionChallenge"),
            Self::BindConnection { .. } => f.write_str("BindConnection(<redacted>)"),
            Self::Register {
                spki_der,
                chain_der,
                ..
            } => write!(
                f,
                "Register {{ spki: <{} bytes>, chain: <{} certificates> }}",
                spki_der.len(),
                chain_der.len()
            ),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum RegistrationReply {
    ConnectionChallenge([u8; 32]),
    ConnectionBound,
    Challenge([u8; 32]),
    /// Registered; the device stays pending until local terminal confirmation.
    Pending {
        fingerprint: Fingerprint,
    },
}

/// The challenge is a live single-use secret: only its size is printed. The fingerprint is
/// public (it is shown to the operator) and may be printed.
impl std::fmt::Debug for RegistrationReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Challenge(c) => write!(f, "Challenge(<{} bytes>)", c.len()),
            Self::ConnectionChallenge(c) => write!(f, "ConnectionChallenge(<{} bytes>)", c.len()),
            Self::ConnectionBound => f.write_str("ConnectionBound"),
            Self::Pending { fingerprint } => f
                .debug_struct("Pending")
                .field("fingerprint", fingerprint)
                .finish(),
        }
    }
}

/// Why a call was refused. Host-local, for the terminal or logs; it holds no key or attestation
/// bytes and is never sent to the phone, which only ever gets [`Unauthorized`] (S23).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Reject {
    #[error("session is not pending")]
    NotPending,
    #[error("session already registered an approval key")]
    AlreadyRegistered,
    #[error("unsupported key algorithm")]
    Algorithm,
    #[error("input exceeds the size bounds")]
    TooLarge,
    #[error("approval key is not a P-256 SubjectPublicKeyInfo")]
    BadKey,
    #[error("invalid device label")]
    BadLabel,
    #[error("challenge could not be issued: {0}")]
    Challenge(#[from] gentle_remote_attestation::ChallengeError),
    #[error("attestation rejected: {0}")]
    Attestation(#[from] gentle_remote_attestation::Error),
    #[error("key properties rejected: {0}")]
    Authz(#[from] gentle_remote_attestation::AuthzError),
    #[error("verification task failed")]
    Task,
    /// A panic poisoned the pending-device lock. Registration fails closed until the host
    /// restarts; this is intended.
    #[error("pending-device state is poisoned")]
    Poisoned,
    #[error("pending state refused the registration: {0}")]
    Activation(#[from] gentle_remote_pairing::ActivationError),
}
