//! Proof of possession of the new key of a registry rotation.
//!
//! ADR-0016: the proof is checked when the record is written and is not in the record bytes;
//! verifiers of the chain never check it.

use crate::signer::{SignError, Signer};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};

/// Domain-separation tag of the rotation challenge (distinct from the registry record tag).
pub const ROTATION_POP_TAG: &[u8] = b"gentle-remote/v1/rotation-pop";

/// Why a proof of possession was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RotationError {
    #[error("public key is not a valid uncompressed P-256 point")]
    BadKey,
    #[error("proof of possession is not a valid signature by the new key")]
    BadProof,
}

/// The message the new key signs: `tag || old key (65) || new key (65) || counter (u64 BE)`.
///
/// `counter` is the counter of the rotation record being written (the head's counter plus one).
/// Binding the old key and the counter stops a proof being replayed for another rotation.
pub fn rotation_challenge(old_pub: &[u8; 65], new_pub: &[u8; 65], counter: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(ROTATION_POP_TAG.len() + 65 + 65 + 8);
    out.extend_from_slice(ROTATION_POP_TAG);
    out.extend_from_slice(old_pub);
    out.extend_from_slice(new_pub);
    out.extend_from_slice(&counter.to_be_bytes());
    out
}

/// Have the new key sign the challenge.
pub fn prove_rotation(
    new_signer: &dyn Signer,
    old_pub: &[u8; 65],
    counter: u64,
) -> Result<[u8; 64], SignError> {
    new_signer.sign(&rotation_challenge(
        old_pub,
        &new_signer.public_key(),
        counter,
    ))
}

/// Check a proof: `sig` must be a low-S signature by `new_pub` over the challenge.
pub fn verify_rotation_pop(
    old_pub: &[u8; 65],
    new_pub: &[u8; 65],
    counter: u64,
    sig: &[u8; 64],
) -> Result<(), RotationError> {
    VerifyingKey::from_sec1_bytes(old_pub).map_err(|_| RotationError::BadKey)?;
    let new_key = VerifyingKey::from_sec1_bytes(new_pub).map_err(|_| RotationError::BadKey)?;
    let sig = Signature::from_slice(sig).map_err(|_| RotationError::BadProof)?;
    // Same low-S rule as the registry, so one signature form exists everywhere.
    if sig.normalize_s() != sig {
        return Err(RotationError::BadProof);
    }
    new_key
        .verify(&rotation_challenge(old_pub, new_pub, counter), &sig)
        .map_err(|_| RotationError::BadProof)
}
