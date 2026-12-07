//! Host-side pairing and approval-key attestation exchanges (EPIC-3 T20, EPIC-4 T33).
//!
//! A pending device obtains separate single-use challenges over E2EE. The connection exchange
//! binds the transcript proof to the attested key; approval registration records the separately
//! attested approval key. Both must succeed before local confirmation can persist a device.
//! Failures return phone-facing [`Unauthorized`] and bind no key.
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
    connection_challenges: Arc<ChallengeStore>,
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
            connection_challenges: Arc::new(challenges.empty_with_same_policy()),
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
        match call {
            RegistrationCall::ConnectionChallenge => {
                if !self.lock_pending()?.is_pending(session) {
                    return Err(Reject::NotPending);
                }
                Ok(RegistrationReply::ConnectionChallenge(
                    self.connection_challenges
                        .issue_connection(session, channel)?,
                ))
            }
            RegistrationCall::BindConnection {
                spki_der,
                proof_der,
                chain_der,
            } => {
                if !self.lock_pending()?.is_pending(session) {
                    return Err(Reject::NotPending);
                }
                self.bind_connection(session, channel, spki_der, proof_der, chain_der)
                    .await
            }
            RegistrationCall::Challenge => {
                self.gate(session)?;
                let challenge = self.challenges.issue(&device_id(session), channel)?;
                Ok(RegistrationReply::Challenge(challenge))
            }
            RegistrationCall::Register {
                algorithm,
                spki_der,
                chain_der,
                label,
            } => {
                self.gate(session)?;
                self.register(
                    session,
                    &device_id(session),
                    channel,
                    algorithm,
                    spki_der,
                    chain_der,
                    label,
                )
                .await
            }
        }
    }

    async fn bind_connection(
        &self,
        session: &[u8; 32],
        channel: &str,
        spki_der: Vec<u8>,
        proof_der: Vec<u8>,
        chain_der: Vec<Vec<u8>>,
    ) -> Result<RegistrationReply, Reject> {
        // A P-256 DER signature is at most 72 bytes (two 33-byte positive INTEGERs).
        if proof_der.len() > 72 {
            return Err(Reject::TooLarge);
        }
        check_sizes(&spki_der, &chain_der)?;
        let (verifier, challenges, expected) = (
            self.verifier.clone(),
            self.connection_challenges.clone(),
            self.expected.clone(),
        );
        let (transcript, channel) = (*session, channel.to_owned());
        let (verified, spki_der) = tokio::task::spawn_blocking(move || -> Result<_, Reject> {
            let attested =
                verifier.verify_connection(&chain_der, &transcript, &channel, &challenges)?;
            let verified = attested.verify_key_properties(&expected, &spki_der)?;
            Ok((verified, spki_der))
        })
        .await
        .map_err(|_| Reject::Task)??;
        self.lock_pending()?
            .bind_device(session, &spki_der, &proof_der, Some(verified))?;
        Ok(RegistrationReply::ConnectionBound)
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
        check_sizes(&spki_der, &chain_der)?;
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

fn check_sizes(spki: &[u8], chain: &[Vec<u8>]) -> Result<(), Reject> {
    if spki.len() > MAX_SPKI_BYTES
        || chain.len() > MAX_CHAIN_CERTS
        || chain.iter().any(|c| c.len() > MAX_CERT_BYTES)
    {
        return Err(Reject::TooLarge);
    }
    Ok(())
}

/// The SubjectPublicKeyInfo must be a P-256 key on the curve (`ApprovalKey::from_sec1` alone
/// does not check membership).
fn check_spki(spki_der: &[u8]) -> Result<(), Reject> {
    let public = PublicKey::from_public_key_der(spki_der).map_err(|_| Reject::BadKey)?;
    ApprovalKey::from_sec1(public.to_sec1_bytes().as_ref())
        .map(drop)
        .map_err(|_| Reject::BadKey)
}
