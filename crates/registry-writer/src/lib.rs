//! Host registry writer (EPIC-3 T14): appends one signed record per change (pair, revoke,
//! set allowlist, rotate) to the registry file, and defines the host-internal device-list
//! encoding the records' devices digest covers (ADR-0017, "Device-list encoding").
//!
//! The writer fails closed: it verifies the whole stored chain, and that the stored device
//! list hashes to the head record's devices digest, before it signs anything. A change that
//! cannot be signed (no presence, cancelled, any signer error) leaves the file byte-identical.
//! The file is replaced atomically. `apply` and `create` hold an exclusive advisory lock on
//! the sibling file `<registry>.lock` for their whole run (a second writer gets `Busy`), and
//! immediately before the install they re-read the registry and require its head to be the one
//! they signed on (otherwise `Conflict`, nothing written). A writer that has seen a head refuses
//! a reloaded chain that does not extend it (`Rollback`), before it signs.
//!
//! File system requirements: hard links (creation) and advisory file locks (every change);
//! without them the writer fails closed (`Io`, `LockUnsupported`) and writes nothing.

#[cfg(test)]
#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is for tests only");

mod devices;
mod store;
mod writer;

pub use devices::{
    Device, DeviceList, LIST_TAG, MAX_ALLOWLIST_ENTRIES, MAX_DEVICES, MAX_LABEL_BYTES,
};
#[cfg(feature = "test-support")]
pub use store::load_fixture;
pub use store::{HARD_MAX_FILE_LEN, Loaded, MAX_FILE_LEN, load, load_bytes, read_registry};
pub use writer::{Applied, Change, RegistryWriter, fingerprint};

use gentle_remote_host_signer::{RotationError, SignError};
use gentle_remote_registry::RegistryError;

/// Why a change or a load was refused. No variant carries key material.
#[derive(Debug, thiserror::Error)]
pub enum WriterError {
    #[error("registry file does not exist")]
    Missing,
    #[error("registry file already exists")]
    AlreadyExists,
    #[error(
        "registry file would exceed its size limit ({MAX_FILE_LEN} bytes; {HARD_MAX_FILE_LEN} for a revocation)"
    )]
    TooLarge,
    /// Another writer holds the registry's lock file.
    #[error("another writer holds the registry lock")]
    Busy,
    /// The registry changed between the load the change was built on and the install.
    #[error("the registry changed while the change was being signed")]
    Conflict,
    #[error("registry install cancelled")]
    InstallCancelled,
    /// The reloaded chain does not extend the head this writer had already seen.
    #[error("the registry chain no longer extends the head this writer saw (rollback or fork)")]
    Rollback,
    /// The new registry is in place, but the directory fsync after the install failed, so the
    /// change may not survive a crash. Not a rollback: the new registry is in place, and
    /// `applied` is the result of the change that landed (print its fingerprint).
    #[error("the new registry is in place but the directory fsync failed: {source}")]
    DirSync {
        source: std::io::Error,
        applied: Box<Applied>,
    },
    /// Something other than a regular file is at `<registry>.lock` (a symlink, directory, FIFO
    /// ...). It is never followed or removed.
    #[error("the registry lock path is not a regular file")]
    LockPath,
    /// Taking the advisory lock failed for a reason other than another writer holding it: the
    /// file system probably does not support advisory locks, which the writer requires.
    #[error("the file system refused the advisory registry lock: {0}")]
    LockUnsupported(std::io::Error),
    #[error("registry file is not a regular file")]
    NotRegular,
    #[error("registry file is corrupt: {0}")]
    Corrupt(&'static str),
    #[error("registry chain refused: {0}")]
    Registry(#[from] RegistryError),
    #[error("stored device list does not match the head record's devices digest")]
    DevicesDigestMismatch,
    #[error("invalid device list: {0}")]
    BadList(&'static str),
    #[error("device is already paired")]
    DuplicateDevice,
    #[error("device is not paired")]
    UnknownDevice,
    #[error("the signer's key is not the registry's current key")]
    SignerMismatch,
    #[error("a rotation needs a proof of possession of the new key")]
    MissingRotationProof,
    #[error("rotation to the key already current")]
    RotationToSameKey,
    #[error("rotation refused: {0}")]
    Rotation(#[from] RotationError),
    #[error("signing failed: {0}")]
    Sign(#[from] SignError),
    #[error("registry I/O error: {0}")]
    Io(#[from] std::io::Error),
}
