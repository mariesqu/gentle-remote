//! Host registry signer (EPIC-3 T13): the `Signer` trait the registry writer signs through, the
//! default passphrase-encrypted key file ([`PassphraseSigner`], ADR-0017), the 0600 blob file
//! it is stored in, and the rotation proof of possession of a new key.
//!
//! Signatures are raw `r || s`, low-S, ECDSA P-256 over SHA-256 of the message: exactly what
//! `gentle-remote-registry` accepts. No hardware backend ships; the `Signer` trait keeps one
//! possible later (see the probe in `examples/se_probe.rs` and ADR-0017).
//!
//! Platforms: macOS, Linux and Windows. On Unix the blob file enforces mode, owner and
//! no-follow opens; on Windows see [`blob`](crate::read_blob) for what is and is not checked.
//!
//! Release profile: release-profile builds of all targets (`--release --all-targets`) and
//! release-profile tests fail by design, see the `test-support` guard below.

// `SoftwareSigner` signs with no presence check, which S4 requires of every real registry
// change: a release build must never carry it. Deliberate: release-profile tests that enable
// test-support fail to compile by design (this repository has no CI or release-profile test
// job); run tests in the debug profile.
// Limit: the guard keys on `debug_assertions`, so a profile that sets `debug-assertions = true`
// in a release build would bypass it. No such profile exists in this workspace; do not add one.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is for tests only");

// ADR-0017: the host supports macOS, Linux and Windows; the key-file code has a Unix and a
// Windows path and nothing else.
#[cfg(not(any(unix, windows)))]
compile_error!("gentle-remote-host-signer supports Unix (macOS, Linux) and Windows only");

mod blob;
mod passphrase;
mod rotation;
mod signer;

pub use blob::{BlobError, MAX_BLOB_LEN, read_blob, write_blob, write_blob_new};
pub use passphrase::{
    KdfParams, PassphrasePrompt, PassphraseSigner, TerminalPrompt, check_kdf_params,
};
pub use rotation::{
    ROTATION_POP_TAG, RotationError, prove_rotation, rotation_challenge, verify_rotation_pop,
};
#[cfg(feature = "test-support")]
pub use signer::SoftwareSigner;
pub use signer::{MIN_PASSPHRASE_CHARS, SignError, Signer, der_to_raw_low_s};
