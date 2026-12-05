//! Host registry writer (EPIC-3 T14): appends one signed record per change (pair, revoke,
//! set allowlist, rotate) to the registry file, and defines the host-internal device-list
//! encoding the records' devices digest covers (ADR-0017, "Device-list encoding").
//!
//! The writer fails closed: it verifies the whole stored chain, and that the stored device
//! list hashes to the head record's devices digest, before it signs anything. A change that
//! cannot be signed (no presence, cancelled, any signer error) leaves the file byte-identical.
//! The file is replaced atomically. There is no cross-process lock: the caller runs one writer
//! at a time (the host's single terminal session).

mod devices;
mod store;
mod writer;

pub use devices::{Device, DeviceList, LIST_TAG, MAX_ALLOWLIST_ENTRIES, MAX_LABEL_BYTES};
pub use store::{Loaded, MAX_FILE_LEN, load};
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
    #[error("registry file would exceed {MAX_FILE_LEN} bytes")]
    TooLarge,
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
