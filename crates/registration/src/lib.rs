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

use std::sync::{Arc, Mutex, MutexGuard};

use gentle_remote_attestation::{ChallengeStore, ExpectedApp, Verifier, verify_key_properties};
use gentle_remote_pairing::{ApprovalKey, DeviceLabel, PendingDevices, RegistrationRequest};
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

/// The host-side registration handler.
///
/// A poisoned pending lock fails closed: every call is refused ([`Reject::Poisoned`], phone-facing
/// [`Unauthorized`]) and nothing is read or stored until the host restarts. This is intended: a
/// thread that panicked mid-update leaves state that is not trusted, and there is no recovery
/// path that could re-trust it.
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

/// Why a [`Registrar`] could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegistrarError {
    /// The challenge store is smaller than the pending set: a misconfiguration, refused at
    /// construction. This is a necessary condition only, not a guarantee. The store is shared and
    /// a dropped session's challenge stays until its TTL, so even with enough capacity a pending
    /// device may still be refused a challenge. That fails closed (`Unauthorized`) and recovers
    /// after the TTL.
    #[error("challenge capacity {challenges} is smaller than pending capacity {pending}")]
    ChallengeCapacity { challenges: usize, pending: usize },
    #[error("pending-device state is poisoned")]
    Poisoned,
}

impl Registrar {
    /// Refuses a `challenges` store whose capacity is smaller than the `pending` capacity.
    ///
    /// This guards against a misconfiguration and does not guarantee that every pending device
    /// gets a challenge: the store is shared and a dropped session's challenge stays until its
    /// TTL, so a refusal (`Unauthorized`, recovering after the TTL) remains possible. A poisoned
    /// `pending` lock gives [`RegistrarError::Poisoned`].
    pub fn new(
        verifier: Arc<Verifier>,
        challenges: Arc<ChallengeStore>,
        expected: ExpectedApp,
        pending: Arc<Mutex<PendingDevices>>,
    ) -> Result<Self, RegistrarError> {
        let pending_capacity = pending
            .lock()
            .map_err(|_| RegistrarError::Poisoned)?
            .capacity();
        if challenges.capacity() < pending_capacity {
            return Err(RegistrarError::ChallengeCapacity {
                challenges: challenges.capacity(),
                pending: pending_capacity,
            });
        }
        Ok(Self {
            verifier,
            challenges,
            expected,
            pending,
        })
    }

    /// Fail closed: a poisoned lock means some thread panicked mid-update, so its state is not
    /// trusted and nothing is read or stored.
    fn lock_pending(&self) -> Result<MutexGuard<'_, PendingDevices>, Reject> {
        self.pending.lock().map_err(|_| Reject::Poisoned)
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
        let pending = self.lock_pending()?;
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
        // An early input check only; the stored key comes from the attestation proof.
        check_spki(&spki_der)?;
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

        // The key and the level come from the proof, which binds them to the attested key.
        let request = RegistrationRequest::attested(properties.verified, label);
        let fingerprint = request.approval_key().fingerprint();
        // The lock is taken after every await and released before returning.
        self.lock_pending()?.register(session, request)?;
        Ok(RegistrationReply::Pending { fingerprint })
    }
}

/// The SubjectPublicKeyInfo must be a P-256 key on the curve (`ApprovalKey::from_sec1` alone
/// does not check membership).
fn check_spki(spki_der: &[u8]) -> Result<(), Reject> {
    let public = PublicKey::from_public_key_der(spki_der).map_err(|_| Reject::BadKey)?;
    ApprovalKey::from_sec1(public.to_sec1_bytes().as_ref())
        .map(drop)
        .map_err(|_| Reject::BadKey)
}
