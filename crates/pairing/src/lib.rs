//! Pairing part 1. Orca offer v2 QR payload (byte-compatible with pinned Orca 8e2fc87),
//! a bounded single-use expiring invite store and the binding of an invite to the E2EE
//! session that presents it.
mod invite;
mod offer;

pub use invite::{Clock, Grant, InviteError, InviteStore, Issued};
pub use offer::{OfferError, PairingOffer, RelayOffer, Scope, parse_pairing_code};
