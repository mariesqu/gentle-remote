//! The Secure Enclave key blob as a 0600 file (design B: never a keychain-persistent key).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::process::geteuid;

/// Largest blob `read_blob` accepts. A CryptoKit Secure Enclave blob is about 430 bytes.
pub const MAX_BLOB_LEN: u64 = 16 * 1024;

/// Why a blob was not read.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("key blob file does not exist")]
    Missing,
    #[error("key blob path is not a regular file (symlinks are refused)")]
    NotRegular,
    #[error("key blob file is not owned by the effective user")]
    NotOwned,
    #[error("key blob file mode {mode:o} is wider than 600")]
    TooPermissive { mode: u32 },
    #[error("key blob file is larger than {MAX_BLOB_LEN} bytes")]
    TooLarge,
    #[error("key blob I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The rename succeeded and the new blob is in place, but the directory fsync failed, so
    /// the replace may not survive a crash. Not a rollback: do not treat as "old blob kept".
    #[error("the new blob is in place but the directory fsync failed: {0}")]
    DirSync(std::io::Error),
}

/// Atomically create or replace `path` with `bytes`, mode 0600.
///
/// The bytes go to a new temp file in the same directory, created with mode 0600 and
/// `create_new` (so it never follows or reuses an existing path), then fsync, then rename over
/// `path`, then fsync of the directory. A reader sees the old blob or the new one, never a
/// partial file; an existing symlink at `path` is replaced, not followed. The directory must
/// exist.
///
/// Errors: `TooLarge` (more than `MAX_BLOB_LEN` bytes, refused before the disk is touched, so
/// `read_blob` could never read the result) and `Io` (any failure before the rename) leave the
/// old blob untouched and remove the temp file. `DirSync` means the rename already happened:
/// the new blob is in place but the directory fsync failed.
pub fn write_blob(path: &Path, bytes: &[u8]) -> Result<(), BlobError> {
    if bytes.len() as u64 > MAX_BLOB_LEN {
        return Err(BlobError::TooLarge);
    }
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

    let renamed = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if let Err(e) = renamed {
        // Best effort: the temp file is still there, the old blob is untouched.
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(BlobError::DirSync)
}

/// Read a blob, refusing anything but a regular, non-symlink file owned by the effective user
/// with mode no wider than 0600.
///
/// The file is opened with `O_NOFOLLOW | O_NONBLOCK`, so a symlink or a FIFO swapped in at the
/// path cannot be followed or block the open. Not tested: `NotOwned` needs a file owned by
/// another uid, which only root can create.
pub fn read_blob(path: &Path) -> Result<Vec<u8>, BlobError> {
    let before = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(BlobError::Missing),
        Err(e) => return Err(e.into()),
    };
    if !before.file_type().is_file() {
        return Err(BlobError::NotRegular);
    }
    let flags = i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())
        .map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
    let mut file = match OpenOptions::new().read(true).custom_flags(flags).open(path) {
        Ok(f) => f,
        // A symlink swapped in after the check.
        Err(e) if e.raw_os_error() == Some(Errno::LOOP.raw_os_error()) => {
            return Err(BlobError::NotRegular);
        }
        Err(e) => return Err(e.into()),
    };
    // The path may have been swapped between the check and the open: the opened file must be
    // the very file that was checked.
    let meta = file.metadata()?;
    if !meta.is_file() || meta.dev() != before.dev() || meta.ino() != before.ino() {
        return Err(BlobError::NotRegular);
    }
    if meta.uid() != geteuid().as_raw() {
        return Err(BlobError::NotOwned);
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
