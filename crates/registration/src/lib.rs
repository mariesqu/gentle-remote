//! Host-side approval-key registration exchange (EPIC-3 T20; S3, S11, S22, S23).
//!
//! Over the E2EE channel a pending device calls registration twice: the first call returns a
//! single-use challenge bound to the device and channel, the second carries the approval key and
//! its attestation chain. Verification runs through `gentle-remote-attestation`; only a full
//! success records the key (still pending, until local terminal confirmation). Every failure is
//! the phone-facing [`Unauthorized`] and stores nothing.
//!
//! No `host.info` handler exists yet; [`capabilities`] is what its builder will list.
pub mod provisional;

use std::sync::{Arc, Mutex};

use gentle_remote_attestation::{
    ChallengeStore, ExpectedApp, SecurityLevel, Verifier, verify_key_properties,
};
use gentle_remote_pairing::{
    ApprovalKey, ClaimedSecurityLevel, DeviceLabel, PendingDevices, RegistrationRequest,
};
use p256::PublicKey;
use p256::pkcs8::DecodePublicKey;

use provisional::{RegistrationCall, RegistrationReply, Reject, Unauthorized};

/// Capability the future `host.info` advertises for this exchange.
pub const CAPABILITY: &str = "approval-key-registration/provisional-1";

pub fn capabilities() -> &'static [&'static str] {
    &[CAPABILITY]
}

/// The only accepted key algorithm.
pub const ALGORITHM: &str = "ecdsa-p256";
pub const MAX_CHAIN_CERTS: usize = 10;
pub const MAX_CERT_BYTES: usize = 16 * 1024;
pub const MAX_SPKI_BYTES: usize = 512;

pub struct Registrar {
    verifier: Arc<Verifier>,
    challenges: Arc<ChallengeStore>,
    expected: ExpectedApp,
    pending: Arc<Mutex<PendingDevices>>,
}

/// Lowercase hex of the session transcript hash: the device id bound into the challenge. The
/// hash is unique to one authenticated E2EE session and is the key `PendingDevices` uses, so a
/// challenge can only be consumed by the session it was issued to.
fn device_id(session: &[u8; 32]) -> String {
    session.iter().map(|b| format!("{b:02x}")).collect()
}

impl Registrar {
    pub fn new(
        verifier: Arc<Verifier>,
        challenges: Arc<ChallengeStore>,
        expected: ExpectedApp,
        pending: Arc<Mutex<PendingDevices>>,
    ) -> Self {
        Self {
            verifier,
            challenges,
            expected,
            pending,
        }
    }

    /// The phone-facing entry point: any failure is [`Unauthorized`], with no detail.
    pub async fn handle(
        &self,
        session: &[u8; 32],
        channel: &str,
        call: RegistrationCall,
    ) -> Result<RegistrationReply, Unauthorized> {
        self.handle_detailed(session, channel, call)
            .await
            .map_err(|_| Unauthorized)
    }

    /// Like [`Registrar::handle`] but keeps the host-local reason for the terminal or logs.
    pub async fn handle_detailed(
        &self,
        session: &[u8; 32],
        channel: &str,
        call: RegistrationCall,
    ) -> Result<RegistrationReply, Reject> {
        self.gate(session)?;
        let device = device_id(session);
        match call {
            RegistrationCall::Challenge => {
                let challenge = self.challenges.issue(&device, channel)?;
                Ok(RegistrationReply::Challenge(challenge))
            }
            RegistrationCall::Register {
                algorithm,
                spki_der,
                chain_der,
                label,
            } => {
                self.register(
                    session, &device, channel, algorithm, spki_der, chain_der, label,
                )
                .await
            }
        }
    }

    /// Only a pending device that has not registered yet may proceed; nothing is touched.
    fn gate(&self, session: &[u8; 32]) -> Result<(), Reject> {
        let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if !pending.is_pending(session) {
            return Err(Reject::NotPending);
        }
        if pending.is_registered(session) {
            return Err(Reject::AlreadyRegistered);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn register(
        &self,
        session: &[u8; 32],
        device: &str,
        channel: &str,
        algorithm: String,
        spki_der: Vec<u8>,
        chain_der: Vec<Vec<u8>>,
        label: String,
    ) -> Result<RegistrationReply, Reject> {
        if algorithm != ALGORITHM {
            return Err(Reject::Algorithm);
        }
        if spki_der.len() > MAX_SPKI_BYTES
            || chain_der.len() > MAX_CHAIN_CERTS
            || chain_der.iter().any(|c| c.len() > MAX_CERT_BYTES)
        {
            return Err(Reject::TooLarge);
        }
        let key = approval_key(&spki_der)?;
        let label = DeviceLabel::new(&label).map_err(|_| Reject::BadLabel)?;

        // The revocation fetch blocks, so verification leaves the async executor.
        let (verifier, challenges, expected) = (
            self.verifier.clone(),
            self.challenges.clone(),
            self.expected.clone(),
        );
        let (device, channel) = (device.to_owned(), channel.to_owned());
        let properties = tokio::task::spawn_blocking(move || -> Result<_, Reject> {
            let attested =
                verifier.verify_registration(&chain_der, &device, &channel, &challenges)?;
            Ok(verify_key_properties(&attested, &expected, &spki_der)?)
        })
        .await
        .map_err(|_| Reject::Task)??;

        let level = match properties.security_level {
            SecurityLevel::TrustedEnvironment => ClaimedSecurityLevel::TrustedEnvironment,
            SecurityLevel::StrongBox => ClaimedSecurityLevel::StrongBox,
        };
        let fingerprint = key.fingerprint();
        // The lock is taken after every await and released before returning.
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .register(session, RegistrationRequest::attested(key, level, label))?;
        Ok(RegistrationReply::Pending { fingerprint })
    }
}

/// SubjectPublicKeyInfo to the 65-byte uncompressed SEC1 approval key; also checks curve
/// membership, which `ApprovalKey::from_sec1` alone does not.
fn approval_key(spki_der: &[u8]) -> Result<ApprovalKey, Reject> {
    let public = PublicKey::from_public_key_der(spki_der).map_err(|_| Reject::BadKey)?;
    ApprovalKey::from_sec1(public.to_sec1_bytes().as_ref()).map_err(|_| Reject::BadKey)
}
