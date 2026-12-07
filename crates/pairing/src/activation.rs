//! Pairing part 2 (T4): pending-device state, the pre-activation gate, host-side local
//! confirmation and trust persistence.
//!
//! A device is *pending* from a successful invite [`Grant`] until local terminal
//! confirmation. Registration of its approval key is bound to the granting session
//! (`Grant::is_for_session`). Trust is persisted only after a positive confirmation.
//!
//! Method names and the registration request are PROVISIONAL internal types (Q5, L5);
//! EPIC-5 fixes the wire schema and replaces them. They are defined only here.
use gentle_remote_attestation::{SecurityLevel, VerifiedKey};
pub use gentle_remote_e2ee::DeviceKey;
use gentle_remote_e2ee::authenticate_device;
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
/// length and prefix are validated here; curve membership is checked by the attestation
/// checks in the registration exchange.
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

/// Security level of the approval key. It is the device's claim unless the request was built
/// with `RegistrationRequest::attested` (then `TrustedDevice::attestation_verified` is true
/// and the level is the attested one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimedSecurityLevel {
    TrustedEnvironment,
    StrongBox,
}

/// Longest accepted device label, in characters.
pub const MAX_LABEL_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    #[error("device label is empty")]
    Empty,
    #[error("device label is longer than {} characters", MAX_LABEL_CHARS)]
    TooLong,
}

/// Approximation of the Unicode general categories Mn, Mc and Me: the combining blocks
/// U+0300..=U+036F, U+1AB0..=U+1AFF, U+1DC0..=U+1DFF, U+20D0..=U+20FF and U+FE20..=U+FE2F,
/// plus an explicit, NOT exhaustive list of Hebrew, Arabic, Indic and Thai mark ranges. A mark
/// of another script that is not listed here and is alphanumeric is displayed unescaped.
fn is_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036F}'
        | '\u{1AB0}'..='\u{1AFF}'
        | '\u{1DC0}'..='\u{1DFF}'
        | '\u{20D0}'..='\u{20FF}'
        | '\u{FE20}'..='\u{FE2F}'
        // Hebrew points
        | '\u{0591}'..='\u{05BD}' | '\u{05BF}' | '\u{05C1}'..='\u{05C2}'
        | '\u{05C4}'..='\u{05C5}' | '\u{05C7}'
        // Arabic marks
        | '\u{0610}'..='\u{061A}' | '\u{064B}'..='\u{065F}' | '\u{0670}'
        | '\u{06D6}'..='\u{06DC}' | '\u{06DF}'..='\u{06E4}' | '\u{06E7}'..='\u{06E8}'
        | '\u{06EA}'..='\u{06ED}'
        // Indic signs and vowel signs (Devanagari, Bengali, Gurmukhi, Gujarati, Oriya,
        // Tamil, Telugu, Kannada, Malayalam, Sinhala)
        | '\u{0900}'..='\u{0903}' | '\u{093A}'..='\u{093C}' | '\u{093E}'..='\u{094F}'
        | '\u{0951}'..='\u{0957}' | '\u{0962}'..='\u{0963}'
        | '\u{0981}'..='\u{0983}' | '\u{09BC}' | '\u{09BE}'..='\u{09CD}' | '\u{09D7}'
        | '\u{0A01}'..='\u{0A03}' | '\u{0A3C}'..='\u{0A51}'
        | '\u{0A81}'..='\u{0A83}' | '\u{0ABC}' | '\u{0ABE}'..='\u{0ACD}'
        | '\u{0B01}'..='\u{0B03}' | '\u{0B3C}' | '\u{0B3E}'..='\u{0B57}'
        | '\u{0B82}' | '\u{0BBE}'..='\u{0BCD}' | '\u{0BD7}'
        | '\u{0C00}'..='\u{0C04}' | '\u{0C3E}'..='\u{0C56}'
        | '\u{0C81}'..='\u{0C83}' | '\u{0CBC}' | '\u{0CBE}'..='\u{0CD6}'
        | '\u{0D00}'..='\u{0D03}' | '\u{0D3B}'..='\u{0D3C}' | '\u{0D3E}'..='\u{0D4D}'
        | '\u{0D57}'
        | '\u{0D81}'..='\u{0D83}' | '\u{0DCA}'..='\u{0DDF}'
        // Thai
        | '\u{0E31}' | '\u{0E34}'..='\u{0E3A}' | '\u{0E47}'..='\u{0E4E}'
    )
}

/// Visible: printable ASCII U+0020..=U+007E (`display` still escapes the backslash, as
/// `\u{5C}`, so an escape written by the device cannot imitate one of ours); non-ASCII characters that are
/// `is_alphanumeric()` and not a Hangul filler (U+115F, U+1160, U+3164, U+FFA0) or a mark
/// per [`is_mark`]; and the typographic apostrophes U+2018 and U+2019.
fn is_shown_raw(c: char) -> bool {
    match c {
        '\u{20}'..='\u{7E}' | '\u{2018}' | '\u{2019}' => true,
        '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}' => false,
        c => !c.is_ascii() && c.is_alphanumeric() && !is_mark(c),
    }
}

/// The name a device gives itself: PROVISIONAL and UNVERIFIED (it is the phone's claim, shown
/// to the operator next to the fingerprint, never an identity).
///
/// [`DeviceLabel::new`] accepts any string with at most [`MAX_LABEL_CHARS`] characters (counted
/// first, without scanning past the limit, so an enormous input is not scanned in full) that
/// has at least one visible character: one that is shown unescaped by [`DeviceLabel::display`]
/// and is not a space. Otherwise it fails with [`LabelError::TooLong`] or [`LabelError::Empty`];
/// nothing else is rejected. The raw label is stored in [`TrustedDevice`].
///
/// [`DeviceLabel::display`] is the only form given to the terminal prompt. It keeps printable
/// ASCII, non-ASCII alphanumeric characters (except the Hangul fillers U+115F, U+1160, U+3164
/// and U+FFA0, and except marks) and U+2018/U+2019; every other character (controls, format,
/// bidi, tag, emoji, marks) and the backslash itself (as `\u{5C}`, so the rendering is
/// unambiguous) becomes `\u{XXXX}` in uppercase hex. Runs of spaces collapse to
/// one and leading and trailing spaces are dropped. Marks are detected by an approximation of
/// the Unicode categories Mn, Mc and Me (combining blocks plus a partial list of Hebrew,
/// Arabic, Indic and Thai ranges, see `is_mark`), so a mark outside those ranges that is
/// alphanumeric is shown as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLabel(String);

impl DeviceLabel {
    pub fn new(label: &str) -> Result<Self, LabelError> {
        // Length first, bounded: never scan past the limit.
        if label.chars().nth(MAX_LABEL_CHARS).is_some() {
            return Err(LabelError::TooLong);
        }
        if !label.chars().any(|c| c != ' ' && is_shown_raw(c)) {
            return Err(LabelError::Empty);
        }
        Ok(Self(label.to_owned()))
    }

    /// The raw label as the device sent it. Never print this to a terminal.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Terminal-safe rendering; see the type documentation.
    pub fn display(&self) -> String {
        let mut out = String::new();
        for c in self.0.chars() {
            if c == ' ' {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
            } else if c != '\\' && is_shown_raw(c) {
                out.push(c);
            } else {
                out.push_str(&format!("\\u{{{:X}}}", c as u32));
            }
        }
        out.truncate(out.trim_end_matches(' ').len());
        out
    }
}

/// PROVISIONAL registration request (Q5).
///
/// Whether the attestation was verified is private: a struct literal cannot claim it. Only
/// [`RegistrationRequest::attested`] sets it, and that needs a [`VerifiedKey`], which exists only
/// after `Verifier::verify_registration` (chain and challenge) and `verify_key_properties` both
/// passed. A production build has no other constructor: `RegistrationRequest::unverified` exists
/// only with the `test-support` feature, and `PendingDevices::confirm` refuses an unverified
/// request unless that feature is on.
///
/// ```compile_fail,E0451
/// use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, RegistrationRequest};
/// let _ = RegistrationRequest {
///     approval_key: ApprovalKey::from_sec1(&[4; 65]).unwrap(),
///     claimed_level: ClaimedSecurityLevel::StrongBox,
///     label: DeviceLabel::new("x").unwrap(),
///     attestation_verified: true,
/// };
/// ```
///
/// Rustdoc on stable does not enforce the pinned error code (a wrong code still passes), so the
/// snippet above must have privacy as its only possible error. This sibling builds every public
/// field value the same way and reads them back through the public accessors:
///
/// ```
/// use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, RegistrationRequest};
/// let _ = ApprovalKey::from_sec1(&[4; 65]);
/// let _ = ClaimedSecurityLevel::StrongBox;
/// let _ = DeviceLabel::new("x").unwrap();
/// fn _read(r: &RegistrationRequest) {
///     let _ = (r.approval_key(), r.claimed_level(), r.label());
/// }
/// ```
///
/// A built request's key and level cannot be replaced, so a verified request cannot be made
/// to carry another key (E0616, private field):
///
/// ```compile_fail,E0616
/// use gentle_remote_pairing::{ClaimedSecurityLevel, RegistrationRequest};
/// fn _swap(r: &mut RegistrationRequest) {
///     r.claimed_level = ClaimedSecurityLevel::StrongBox;
/// }
/// ```
///
/// Its sibling, writing through a local of the same type, compiles:
///
/// ```
/// use gentle_remote_pairing::ClaimedSecurityLevel;
/// fn _swap(mut level: ClaimedSecurityLevel) -> ClaimedSecurityLevel {
///     level = ClaimedSecurityLevel::StrongBox;
///     level
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationRequest {
    // Every field is private: a verified request's key and level must stay the ones its
    // proof carried, so they are readable but never replaceable after construction.
    approval_key: ApprovalKey,
    claimed_level: ClaimedSecurityLevel,
    /// The device's own, unverified name; validated by [`DeviceLabel::new`].
    label: DeviceLabel,
    attestation_verified: bool,
}

impl RegistrationRequest {
    /// A claim only: the level is not backed by a verified attestation (S3 makes attestation
    /// required, so only tests may create one). Compiled only with the `test-support` feature,
    /// which only a `[dev-dependencies]` entry may enable.
    #[cfg(feature = "test-support")]
    pub fn unverified(
        approval_key: ApprovalKey,
        claimed_level: ClaimedSecurityLevel,
        label: DeviceLabel,
    ) -> Self {
        Self {
            approval_key,
            claimed_level,
            label,
            attestation_verified: false,
        }
    }

    /// For the registration exchange only. The key and the level come from the proof itself:
    /// a [`VerifiedKey`] exists only after the attestation chain, the host challenge and the key
    /// properties all verified, and it cannot be paired with any other key or level.
    pub fn attested(proof: VerifiedKey, label: DeviceLabel) -> Self {
        let claimed_level = match proof.security_level() {
            SecurityLevel::TrustedEnvironment => ClaimedSecurityLevel::TrustedEnvironment,
            SecurityLevel::StrongBox => ClaimedSecurityLevel::StrongBox,
        };
        Self {
            // The proof's point is a valid uncompressed P-256 point: 65 bytes, prefix 0x04.
            approval_key: ApprovalKey(*proof.sec1()),
            claimed_level,
            label,
            attestation_verified: true,
        }
    }

    pub fn attestation_verified(&self) -> bool {
        self.attestation_verified
    }

    pub fn approval_key(&self) -> &ApprovalKey {
        &self.approval_key
    }

    pub fn claimed_level(&self) -> ClaimedSecurityLevel {
        self.claimed_level
    }

    pub fn label(&self) -> &DeviceLabel {
        &self.label
    }
}

/// What the trust store persists after a positive confirmation.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustedDevice {
    /// P-256 connection key (canonical DER SPKI, ADR-0020 Amendment 1) authenticated by the
    /// granting session, not supplied by registration.
    pub device_key: DeviceKey,
    pub approval_key: ApprovalKey,
    pub claimed_level: ClaimedSecurityLevel,
    /// The device's unverified self-chosen name, raw; show it only via `display()`.
    pub label: DeviceLabel,
    /// True only when the registration exchange verified the attestation; otherwise
    /// `claimed_level` is only a claim.
    pub attestation_verified: bool,
}

impl std::fmt::Debug for TrustedDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedDevice")
            .field("device_key", &"<redacted>")
            .field("approval_key", &self.approval_key)
            .field("claimed_level", &self.claimed_level)
            .field("label", &self.label)
            .field("attestation_verified", &self.attestation_verified)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptFailed;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreFailed;

/// The host-local terminal prompt. It is never reachable from the phone-facing channel.
/// `Ok(true)` is the only positive answer. The level and the label are the device's claims;
/// when `attestation_verified` is false the terminal must show the level as unverified, and
/// the label is always unverified. `label` is [`DeviceLabel::display`], never the raw label.
pub trait ConfirmPrompt {
    fn confirm(
        &mut self,
        fingerprint: &Fingerprint,
        label: &str,
        claimed_level: ClaimedSecurityLevel,
        attestation_verified: bool,
    ) -> Result<bool, PromptFailed>;
}

/// Persistent trust (the Secure Enclave registry from T13 on). Called only after a
/// positive confirmation.
pub trait TrustStore {
    fn persist(&mut self, device: TrustedDevice) -> Result<(), StoreFailed>;
}

/// Failure to admit a session that has spent an invite.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AdmitError {
    /// The grant was not admitted and can be retried when a slot opens.
    #[error("too many pending devices")]
    Full(Grant),
    #[error("session already has a pending device")]
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ActivationError {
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
    #[error("the registration is not attestation-verified")]
    Unverified,
    #[error("no authenticated device key for this session")]
    MissingDeviceKey,
    #[error("device proof invalid")]
    BadDeviceProof,
    #[error("connection-key attestation required")]
    MissingConnectionAttestation,
    #[error("connection-key attestation does not match the pairing proof")]
    ConnectionAttestationMismatch,
    #[error("device key already bound to this session")]
    DeviceKeyAlreadyBound,
}

struct Pending {
    grant: Grant,
    device_key: Option<DeviceKey>,
    request: Option<RegistrationRequest>,
}

/// Bounded set of pending devices, each bound to its granting session.
pub struct PendingDevices {
    capacity: usize,
    entries: Vec<Pending>,
    /// Test-only switch: let `confirm` accept a request that is not attestation-verified.
    #[cfg(feature = "test-support")]
    allow_unverified: bool,
}

impl PendingDevices {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Vec::new(),
            #[cfg(feature = "test-support")]
            allow_unverified: false,
        }
    }

    /// The most pending devices this set holds at once.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Test-only: let `confirm` accept requests that are not attestation-verified, so tests can
    /// exercise the prompt and store flows with `RegistrationRequest::unverified`. Without this
    /// call `confirm` returns [`ActivationError::Unverified`]. Does not exist in a production
    /// build.
    #[cfg(feature = "test-support")]
    pub fn allow_unverified_for_tests(&mut self) {
        self.allow_unverified = true;
    }

    fn unverified_allowed(&self) -> bool {
        #[cfg(feature = "test-support")]
        {
            self.allow_unverified
        }
        #[cfg(not(feature = "test-support"))]
        {
            false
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

    /// The gate state of the session: `Some(Pending)` while it is pending, `None` otherwise.
    pub fn state(&self, session: &[u8; 32]) -> Option<DeviceState> {
        self.is_pending(session).then_some(DeviceState::Pending)
    }

    /// True when the session is pending and has already registered an approval key.
    pub fn is_registered(&self, session: &[u8; 32]) -> bool {
        self.position(session)
            .is_some_and(|i| self.entries[i].request.is_some())
    }

    /// Start the pending state for the session that spent an invite.
    /// On capacity refusal, returns the original grant in [`AdmitError::Full`].
    pub fn admit(&mut self, grant: Grant) -> Result<(), AdmitError> {
        if self.is_pending(grant.transcript_hash()) {
            return Err(AdmitError::Duplicate);
        }
        if self.entries.len() >= self.capacity {
            return Err(AdmitError::Full(grant));
        }
        self.entries.push(Pending {
            grant,
            device_key: None,
            request: None,
        });
        Ok(())
    }

    /// Bind the proof once, only with a verified connection attestation for this exact pairing.
    pub fn bind_device(
        &mut self,
        session: &[u8; 32],
        public_key: &[u8],
        proof: &[u8],
        attested: Option<gentle_remote_attestation::VerifiedConnectionKey>,
    ) -> Result<(), ActivationError> {
        let attested = attested.ok_or(ActivationError::MissingConnectionAttestation)?;
        if !attested.matches(session, public_key) {
            return Err(ActivationError::ConnectionAttestationMismatch);
        }
        self.bind_connection_proof(session, public_key, proof)
    }

    /// Test fixtures only: still verifies the connection proof, but skips Android attestation.
    #[cfg(feature = "test-support")]
    pub fn bind_unattested_connection_key_for_tests(
        &mut self,
        session: &[u8; 32],
        public_key: &[u8],
        proof: &[u8],
    ) -> Result<(), ActivationError> {
        self.bind_connection_proof(session, public_key, proof)
    }

    fn bind_connection_proof(
        &mut self,
        session: &[u8; 32],
        public_key: &[u8],
        proof: &[u8],
    ) -> Result<(), ActivationError> {
        let i = self.position(session).ok_or(ActivationError::NotPending)?;
        let entry = &mut self.entries[i];
        if entry.device_key.is_some() {
            return Err(ActivationError::DeviceKeyAlreadyBound);
        }
        let key = authenticate_device(entry.grant.transcript_hash(), public_key, proof)
            .map_err(|_| ActivationError::BadDeviceProof)?;
        entry.device_key = Some(key);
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
        let Some(registered) = &self.entries[i].request else {
            return Err(ActivationError::NotRegistered);
        };
        // Before the prompt: S3 makes attestation required, so an operator is never asked to
        // approve a key whose attestation was not verified.
        if !registered.attestation_verified && !self.unverified_allowed() {
            return Err(ActivationError::Unverified);
        }
        let device_key = self.entries[i]
            .device_key
            .ok_or(ActivationError::MissingDeviceKey)?;
        let entry = self.entries.swap_remove(i);
        let request = entry.request.ok_or(ActivationError::NotRegistered)?;
        if !live(session) {
            return Err(ActivationError::SessionGone);
        }
        let fingerprint = request.approval_key.fingerprint();
        let attestation_verified = request.attestation_verified;
        match prompt.confirm(
            &fingerprint,
            &request.label.display(),
            request.claimed_level,
            attestation_verified,
        ) {
            Ok(true) => {}
            Ok(false) => return Err(ActivationError::Declined),
            Err(PromptFailed) => return Err(ActivationError::PromptFailed),
        }
        if !live(session) {
            return Err(ActivationError::SessionGone);
        }
        store
            .persist(TrustedDevice {
                device_key,
                approval_key: request.approval_key,
                claimed_level: request.claimed_level,
                label: request.label,
                attestation_verified,
            })
            .map_err(|StoreFailed| ActivationError::StoreFailed)?;
        Ok(fingerprint)
    }
}
