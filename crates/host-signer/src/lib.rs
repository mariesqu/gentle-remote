//! Host registry signer (EPIC-3 T13): the `Signer` trait the registry writer signs through, a
//! 0600 key-blob file for the Secure Enclave key (design B: never keychain-persistent), and the
//! rotation proof of possession of a new key.
//!
//! Signatures are raw `r || s`, low-S, ECDSA P-256 over SHA-256 of the message: exactly what
//! `gentle-remote-registry` accepts. No Secure Enclave backend ships yet; see the probe in
//! `examples/se_probe.rs` and the report of T13.
//!
//! Unix only: the blob file relies on Unix modes, ownership and open flags.
//!
//! Release profile: release-profile builds of all targets (`--release --all-targets`) and
//! release-profile tests fail by design, see the `test-support` guard below.
#[cfg(not(unix))]
compile_error!("gentle-remote-host-signer supports Unix only");

// `SoftwareSigner` signs with no presence check, which S4 requires of every real registry
// change: a release build must never carry it. Deliberate: release-profile tests that enable
// test-support fail to compile by design (this repository has no CI or release-profile test
// job); run tests in the debug profile.
// Limit: the guard keys on `debug_assertions`, so a profile that sets `debug-assertions = true`
// in a release build would bypass it. No such profile exists in this workspace; do not add one.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is for tests only");

mod blob;
mod rotation;
mod signer;

pub use blob::{BlobError, MAX_BLOB_LEN, read_blob, write_blob};
pub use rotation::{
    ROTATION_POP_TAG, RotationError, prove_rotation, rotation_challenge, verify_rotation_pop,
};
#[cfg(feature = "test-support")]
pub use signer::SoftwareSigner;
pub use signer::{SignError, Signer, der_to_raw_low_s};
