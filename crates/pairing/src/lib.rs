//! Pairing part 1. Orca offer v2 QR payload (byte-compatible with pinned Orca 8e2fc87),
//! a bounded single-use expiring invite store and the binding of an invite to the E2EE
//! session that presents it.
// The approval- and connection-key fixture bypasses skip required attestation: a release
// build must never carry them. Deliberate: release-profile tests that enable test-support fail to
// compile by design (this repository has no CI or release-profile test job); run tests in the
// debug profile.
// Limit: the guard keys on `debug_assertions`, so a profile that sets `debug-assertions = true`
// in a release build would bypass it. No such profile exists in this workspace; do not add one.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is for tests only");

mod activation;
mod invite;
mod offer;

pub use activation::{
    ActivationError, AdmitError, ApprovalKey, ApprovalKeyError, ClaimedSecurityLevel,
    ConfirmPrompt, DeviceKey, DeviceLabel, DeviceState, Fingerprint, LabelError, MAX_LABEL_CHARS,
    METHOD_HOST_INFO, METHOD_REGISTER_APPROVAL_KEY, PendingDevices, PromptFailed,
    RegistrationRequest, StoreFailed, TrustStore, TrustedDevice, Unauthorized, gate, guarded,
};

pub use invite::{Clock, Grant, InviteError, InviteStore, Issued};
pub use offer::{OfferError, PairingOffer, RelayOffer, Scope, parse_pairing_code};
