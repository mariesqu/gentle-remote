//! The Secure Enclave key blob as a 0600 file (design B: never a keychain-persistent key).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Largest blob `read_blob` accepts. A CryptoKit Secure Enclave blob is about 430 bytes.
pub const MAX_BLOB_LEN: u64 = 16 * 1024;

/// Why a blob was not read.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("key blob file does not exist")]
    Missing,
    #[error("key blob path is not a regular file (symlinks are refused)")]
    NotRegular,
    #[error("key blob file mode {mode:o} is wider than 600")]
    TooPermissive { mode: u32 },
    #[error("key blob file is larger than {MAX_BLOB_LEN} bytes")]
    TooLarge,
    #[error("key blob I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Atomically create or replace `path` with `bytes`, mode 0600.
///
/// The bytes go to a new temp file in the same directory, created with mode 0600 and
/// `create_new` (so it never follows or reuses an existing path), then fsync, then rename over
/// `path`, then fsync of the directory. A reader sees the old blob or the new one, never a
/// partial file; an existing symlink at `path` is replaced, not followed. On failure the temp
/// file is removed and `path` is untouched. The directory must exist.
pub fn write_blob(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::from(ErrorKind::InvalidInput))?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".tmp-");
    for b in nonce {
        tmp_name.push(format!("{b:02x}"));
    }
    let tmp = dir.join(tmp_name);

    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        // Best effort: after a successful rename the temp name no longer exists.
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Read a blob, refusing anything but a regular, non-symlink file with mode no wider than 0600.
pub fn read_blob(path: &Path) -> Result<Vec<u8>, BlobError> {
    let before = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(BlobError::Missing),
        Err(e) => return Err(e.into()),
    };
    if !before.file_type().is_file() {
        return Err(BlobError::NotRegular);
    }
    let mut file = File::open(path)?;
    // The path may have been swapped between the check and the open: the opened file must be
    // the very file that was checked.
    let meta = file.metadata()?;
    if !meta.is_file() || meta.dev() != before.dev() || meta.ino() != before.ino() {
        return Err(BlobError::NotRegular);
    }
    let mode = meta.mode() & 0o7777;
    if mode & !0o600 != 0 {
        return Err(BlobError::TooPermissive { mode });
    }
    let mut out = Vec::new();
    Read::take(&mut file, MAX_BLOB_LEN + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX_BLOB_LEN {
        return Err(BlobError::TooLarge);
    }
    Ok(out)
}
