//! Pairing part 2 (T4): pending-device state, the pre-activation gate, host-side local
//! confirmation and trust persistence.
//!
//! A device is *pending* from a successful invite [`Grant`] until local terminal
//! confirmation. Registration of its approval key is bound to the granting session
//! (`Grant::is_for_session`). Trust is persisted only after a positive confirmation.
//!
//! Method names and the registration request are PROVISIONAL internal types (Q5, L5);
//! EPIC-5 fixes the wire schema and replaces them. They are defined only here.
use sha2::{Digest, Sha256};

use crate::invite::Grant;

/// `host.info` is the only method besides registration a pending device may call.
pub const METHOD_HOST_INFO: &str = "host.info";
/// PROVISIONAL registration method name (PROTOCOL.md: fixed in EPIC-5).
pub const METHOD_REGISTER_APPROVAL_KEY: &str = "device.registerApprovalKey";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Pending,
    Active,
}

/// The typed `unauthorized` error. A rejected call has had no side effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unauthorized")]
pub struct Unauthorized;

/// Pre-activation allowlist (S22): a pending device may call exactly `host.info` and the
/// registration method, matched exactly. An active device is not restricted here; its
/// other authorization is enforced elsewhere.
pub fn gate(state: DeviceState, method: &str) -> Result<(), Unauthorized> {
    match state {
        DeviceState::Active => Ok(()),
        DeviceState::Pending
            if method == METHOD_HOST_INFO || method == METHOD_REGISTER_APPROVAL_KEY =>
        {
            Ok(())
        }
        DeviceState::Pending => Err(Unauthorized),
    }
}

/// Run `handler` only when [`gate`] allows the call, so a rejected call never reaches it.
pub fn guarded<R>(
    state: DeviceState,
    method: &str,
    handler: impl FnOnce() -> R,
) -> Result<R, Unauthorized> {
    gate(state, method)?;
    Ok(handler())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalKeyError {
    #[error("approval key must be 65 bytes")]
    Length,
    #[error("approval key must be an uncompressed SEC1 point (0x04 prefix)")]
    Prefix,
}

/// P-256 approval public key, SEC1 uncompressed (65 bytes, `0x04 || X || Y`). Only the
/// length and prefix are validated here; curve membership is checked with the T18
/// attestation work.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalKey([u8; 65]);

impl ApprovalKey {
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, ApprovalKeyError> {
        let raw: [u8; 65] = bytes.try_into().map_err(|_| ApprovalKeyError::Length)?;
        if raw[0] != 0x04 {
            return Err(ApprovalKeyError::Prefix);
        }
        Ok(Self(raw))
    }

    pub fn as_bytes(&self) -> &[u8; 65] {
        &self.0
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(Sha256::digest(self.0).into())
    }
}

impl std::fmt::Debug for ApprovalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApprovalKey(<redacted>)")
    }
}

/// Approval-key fingerprint: SHA-256 of the 65-byte SEC1 key, shown as 64 lowercase hex
/// characters in 16 groups of four separated by single spaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, pair) in self.0.chunks(2).enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{:02x}{:02x}", pair[0], pair[1])?;
        }
        Ok(())
    }
}

/// Security level the device *claims* for its approval key. It is unverified until T18
/// checks the attestation chain (then `TrustedDevice::attestation_verified` becomes true)
/// and rejects software keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimedSecurityLevel {
    TrustedEnvironment,
    StrongBox,
}

/// PROVISIONAL registration request (Q5). TODO(T18): built from a verified attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationRequest {
    pub approval_key: ApprovalKey,
    pub claimed_level: ClaimedSecurityLevel,
}

/// What the trust store persists after a positive confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedDevice {
    pub approval_key: ApprovalKey,
    pub claimed_level: ClaimedSecurityLevel,
    /// False until T18 verifies the attestation; `claimed_level` is then only a claim.
    pub attestation_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptFailed;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreFailed;

/// The host-local terminal prompt. It is never reachable from the phone-facing channel.
/// `Ok(true)` is the only positive answer. The level is the device's claim; when
/// `attestation_verified` is false the terminal must show it as unverified.
pub trait ConfirmPrompt {
    fn confirm(
        &mut self,
        fingerprint: &Fingerprint,
        claimed_level: ClaimedSecurityLevel,
        attestation_verified: bool,
    ) -> Result<bool, PromptFailed>;
}

/// Persistent trust (the Secure Enclave registry from T13 on). Called only after a
/// positive confirmation.
pub trait TrustStore {
    fn persist(&mut self, device: TrustedDevice) -> Result<(), StoreFailed>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ActivationError {
    #[error("too many pending devices")]
    Full,
    #[error("session already has a pending device")]
    Duplicate,
    #[error("no pending device for this session")]
    NotPending,
    #[error("approval key already registered")]
    AlreadyRegistered,
    #[error("no approval key registered yet")]
    NotRegistered,
    #[error("confirmation declined")]
    Declined,
    #[error("confirmation prompt failed")]
    PromptFailed,
    #[error("session ended before confirmation")]
    SessionGone,
    #[error("trust store failed")]
    StoreFailed,
}

struct Pending {
    grant: Grant,
    request: Option<RegistrationRequest>,
}

/// Bounded set of pending devices, each bound to its granting session.
pub struct PendingDevices {
    capacity: usize,
    entries: Vec<Pending>,
}

impl PendingDevices {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Vec::new(),
        }
    }

    fn position(&self, session: &[u8; 32]) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.grant.is_for_session(session))
    }

    pub fn is_pending(&self, session: &[u8; 32]) -> bool {
        self.position(session).is_some()
    }

    /// Start the pending state for the session that spent an invite.
    pub fn admit(&mut self, grant: Grant) -> Result<(), ActivationError> {
        if self.is_pending(&grant.transcript_hash) {
            return Err(ActivationError::Duplicate);
        }
        if self.entries.len() >= self.capacity {
            return Err(ActivationError::Full);
        }
        self.entries.push(Pending {
            grant,
            request: None,
        });
        Ok(())
    }

    /// Record the approval key, only for the granting session and only once.
    pub fn register(
        &mut self,
        session: &[u8; 32],
        request: RegistrationRequest,
    ) -> Result<(), ActivationError> {
        let i = self.position(session).ok_or(ActivationError::NotPending)?;
        if self.entries[i].request.is_some() {
            return Err(ActivationError::AlreadyRegistered);
        }
        self.entries[i].request = Some(request);
        Ok(())
    }

    /// The session ended: forget its pending device.
    pub fn drop_session(&mut self, session: &[u8; 32]) {
        if let Some(i) = self.position(session) {
            self.entries.swap_remove(i);
        }
    }

    /// Ask the local operator and, only on a positive answer for a still-live session,
    /// persist the device. Once the prompt has been shown, every outcome other than success
    /// drops the pending device; `live` is checked again after the prompt because the
    /// operator may take long. Returns the fingerprint that was confirmed.
    pub fn confirm(
        &mut self,
        session: &[u8; 32],
        prompt: &mut dyn ConfirmPrompt,
        store: &mut dyn TrustStore,
        live: &dyn Fn(&[u8; 32]) -> bool,
    ) -> Result<Fingerprint, ActivationError> {
        let i = self.position(session).ok_or(ActivationError::NotPending)?;
        if self.entries[i].request.is_none() {
            return Err(ActivationError::NotRegistered);
        }
        let entry = self.entries.swap_remove(i);
        let request = entry.request.ok_or(ActivationError::NotRegistered)?;
        if !live(session) {
            return Err(ActivationError::SessionGone);
        }
        let fingerprint = request.approval_key.fingerprint();
        // TODO(T18): set this from the verified attestation chain.
        let attestation_verified = false;
        match prompt.confirm(&fingerprint, request.claimed_level, attestation_verified) {
            Ok(true) => {}
            Ok(false) => return Err(ActivationError::Declined),
            Err(PromptFailed) => return Err(ActivationError::PromptFailed),
        }
        if !live(session) {
            return Err(ActivationError::SessionGone);
        }
        store
            .persist(TrustedDevice {
                approval_key: request.approval_key,
                claimed_level: request.claimed_level,
                attestation_verified,
            })
            .map_err(|StoreFailed| ActivationError::StoreFailed)?;
        Ok(fingerprint)
    }
}
