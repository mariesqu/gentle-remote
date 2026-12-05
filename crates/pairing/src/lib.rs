//! Pairing part 1. Orca offer v2 QR payload (byte-compatible with pinned Orca 8e2fc87),
//! a bounded single-use expiring invite store and the binding of an invite to the E2EE
//! session that presents it.
mod activation;
mod invite;
mod offer;

pub use activation::{
    ActivationError, ApprovalKey, ApprovalKeyError, ClaimedSecurityLevel, ConfirmPrompt,
    DeviceLabel, DeviceState, Fingerprint, LabelError, MAX_LABEL_CHARS, METHOD_HOST_INFO,
    METHOD_REGISTER_APPROVAL_KEY, PendingDevices, PromptFailed, RegistrationRequest, StoreFailed,
    TrustStore, TrustedDevice, Unauthorized, gate, guarded,
};

pub use invite::{Clock, Grant, InviteError, InviteStore, Issued};
pub use offer::{OfferError, PairingOffer, RelayOffer, Scope, parse_pairing_code};
