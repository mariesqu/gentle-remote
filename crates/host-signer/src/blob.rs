//! The host signing key file as a small 0600 blob (never a keychain-persistent key).
//!
//! # Platforms
//!
//! **Unix (macOS, Linux):** the file is created with mode 0600, read only if it is a regular
//! file owned by the effective user with a mode no wider than 0600, opened with
//! `O_NOFOLLOW | O_NONBLOCK`, and the directory is fsynced after the rename.
//!
//! **Windows (compiled and type-checked for `x86_64-pc-windows-msvc`, not run in any test):**
//! - Writing: the temp file is written in the same directory and renamed over the target
//!   (`std::fs::rename` replaces an existing file on Windows); `write_blob_new` installs it with
//!   `std::fs::hard_link` instead, which fails if the target exists (NTFS; a file system without
//!   hard links makes it fail with `Io`, nothing is created).
//! - Reading: the path is checked with `symlink_metadata` (a symlink or reparse point is
//!   refused), then opened with `FILE_FLAG_OPEN_REPARSE_POINT`, so a reparse point swapped in
//!   afterwards is opened as itself, not followed, and refused from its attributes. The opened
//!   file must be a regular non-reparse file with the same length and last-write time as the
//!   file that was checked. That identity comparison is **best effort**: the stable standard
//!   library does not expose the volume serial number and file index, so a swap by a file with
//!   the same length and timestamp is not detected. Nothing stronger is guaranteed.
//! - Not checked: mode, owner and the directory fsync (Windows has no Unix mode; the key is
//!   passphrase-encrypted, ADR-0017; the default location is the user's profile directory whose
//!   default ACL is user-only). Checking the ACL would need the security APIs of the `windows`
//!   crate, which this crate does not use because it forbids unsafe code; that is listed in
//!   ADR-0017 as later hardening.
//!
//! The classification of a symlink swapped in between the check and the open as `NotRegular`
//! is guaranteed on Linux and macOS (the open fails with `ELOOP`); other BSDs may report `Io`.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

#[cfg(unix)]
use rustix::fs::OFlags;
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use rustix::process::geteuid;

/// Largest blob `read_blob` accepts. The passphrase key file is 170 bytes.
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
    #[error("key blob file already exists")]
    AlreadyExists,
    #[error("key blob I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The rename succeeded and the new blob is in place, but the directory fsync failed, so
    /// the replace may not survive a crash. Not a rollback: do not treat as "old blob kept".
    #[error("the new blob is in place but the directory fsync failed: {0}")]
    DirSync(std::io::Error),
}

/// Fsync a directory so a rename in it survives a crash. Unix only; Windows has no equivalent
/// and the step is a no-op there.
#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir).and_then(|d| d.sync_all())
}

#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Create the temp file: mode 0600 on Unix, `create_new` everywhere.
///
/// `create_new` is what turns a pre-existing file at the temp name into an error; the
/// collision test through `write_via_temp` pre-creates that file and fails if it is dropped.
fn create_temp(tmp: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(tmp)
}

/// Atomically create or replace `path` with `bytes`, mode 0600 (Unix).
///
/// The bytes go to a new temp file in the same directory, created with `create_new` (so it
/// never follows or reuses an existing path) and mode 0600 on Unix, then fsync, then rename
/// over `path`, then (Unix) fsync of the directory. A reader sees the old blob or the new one,
/// never a partial file; an existing symlink at `path` is replaced, not followed. The directory
/// must exist.
///
/// Errors: `TooLarge` (more than `MAX_BLOB_LEN` bytes, refused before the disk is touched, so
/// `read_blob` could never read the result) and `Io` (any failure before the rename) leave the
/// old blob untouched and remove the temp file. `DirSync` means the rename already happened:
/// the new blob is in place but the directory fsync failed.
pub fn write_blob(path: &Path, bytes: &[u8]) -> Result<(), BlobError> {
    write_blob_with(path, bytes, &sync_dir)
}

/// `write_blob` with an injectable directory sync, so the `DirSync` path is testable.
pub(crate) fn write_blob_with(
    path: &Path,
    bytes: &[u8],
    sync: &dyn Fn(&Path) -> std::io::Result<()>,
) -> Result<(), BlobError> {
    write_inner(path, bytes, sync, true)
}

/// Create `path` with `bytes`, mode 0600 (Unix), and never replace anything.
///
/// Same temp file, fsync and directory fsync as [`write_blob`], but the temp file is installed
/// with `std::fs::hard_link`, which fails if `path` exists (an existing file, directory or
/// symlink, never followed) on Unix and on Windows NTFS, then the temp name is removed. The
/// check and the install are one operation, so a file that appears at `path` at any time
/// before it is not replaced.
///
/// Errors: `AlreadyExists` if anything is at `path` (the temp file is removed, the other file
/// is untouched); `TooLarge`; `Io` (including a file system without hard links, such as FAT:
/// nothing is created); `DirSync` as for [`write_blob`], with the new blob in place. If only
/// the removal of the temp name fails after the install, the error is ignored: the blob is in
/// place and the leftover name is a second link to the same 0600 file.
pub fn write_blob_new(path: &Path, bytes: &[u8]) -> Result<(), BlobError> {
    write_blob_new_with(path, bytes, &sync_dir)
}

/// `write_blob_new` with an injectable directory sync.
pub(crate) fn write_blob_new_with(
    path: &Path,
    bytes: &[u8],
    sync: &dyn Fn(&Path) -> std::io::Result<()>,
) -> Result<(), BlobError> {
    write_inner(path, bytes, sync, false)
}

/// The shared writer: `replace` renames over `path`, otherwise the temp file is hard-linked
/// to `path`, which fails if it exists.
fn write_inner(
    path: &Path,
    bytes: &[u8],
    sync: &dyn Fn(&Path) -> std::io::Result<()>,
    replace: bool,
) -> Result<(), BlobError> {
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
    write_via_temp(path, bytes, sync, replace, &dir.join(tmp_name))
}

/// `write_inner` with the temp path chosen by the caller (a seam so a temp-name collision is
/// testable; the random name cannot be forced to collide).
fn write_via_temp(
    path: &Path,
    bytes: &[u8],
    sync: &dyn Fn(&Path) -> std::io::Result<()>,
    replace: bool,
    tmp: &Path,
) -> Result<(), BlobError> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp = tmp.to_path_buf();

    // A file already at the temp name is not ours: leave it alone, and report a collision as
    // `Io`, never as the target's `AlreadyExists`. From here on the temp file is ours.
    let mut f = match create_temp(&tmp) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return Err(std::io::Error::other("temp file name collision").into());
        }
        Err(e) => return Err(e.into()),
    };
    let tmp_ref = &tmp;
    let renamed = (move || -> std::io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        // Closed before the rename (Windows cannot rename an open file).
        drop(f);
        if replace {
            fs::rename(tmp_ref, path)
        } else {
            fs::hard_link(tmp_ref, path)
        }
    })();
    if let Err(e) = renamed {
        // Best effort: the temp file is still there, the old blob is untouched.
        let _ = fs::remove_file(&tmp);
        if !replace && e.kind() == ErrorKind::AlreadyExists {
            return Err(BlobError::AlreadyExists);
        }
        return Err(e.into());
    }
    if !replace {
        // The blob is installed under its final name; drop the temp name (best effort).
        let _ = fs::remove_file(&tmp);
    }
    sync(dir).map_err(BlobError::DirSync)
}

/// Read a blob. The returned allocation is [`Zeroizing`]: it is wiped when the value drops.
/// Only that returned allocation is covered: no guarantee is made for any intermediate
/// buffer used while reading, nor for the bytes of a read that fails.
///
/// Unix: refuses anything but a regular, non-symlink file owned by the effective user with
/// mode no wider than 0600; the file is opened with `O_NOFOLLOW | O_NONBLOCK`, so a symlink or
/// a FIFO swapped in at the path cannot be followed or block the open.
/// Windows: refuses a symlink or reparse point and anything that is not a regular file; mode
/// and owner are not checked (see the module documentation).
pub fn read_blob(path: &Path) -> Result<Zeroizing<Vec<u8>>, BlobError> {
    let before = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(BlobError::Missing),
        Err(e) => return Err(e.into()),
    };
    // Known surviving mutant: on Unix this pre-check is redundant (the `O_NOFOLLOW` open and the
    // regular-file check in `open_and_read` refuse the same paths), so removing it is not
    // observable there. It matters on Windows, where the open is the only other guard.
    if !before.file_type().is_file() || is_reparse_point(&before) {
        return Err(BlobError::NotRegular);
    }
    open_and_read(path, &before).map(Zeroizing::new)
}

#[cfg(windows)]
fn is_reparse_point(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(m: &fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

/// Open `path` without following symlinks or blocking, check that it is the very file `before`
/// described, regular, owned by the effective user and no wider than 0600, and read it
/// (bounded). The step after the lstat pre-check, separate so a FIFO or a swapped symlink can
/// reach it in tests.
#[cfg(unix)]
pub(crate) fn open_and_read(path: &Path, before: &fs::Metadata) -> Result<Vec<u8>, BlobError> {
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
    // Known surviving mutant: the `dev` comparison cannot be exercised without two file
    // systems on one path; the `ino` comparison is tested by the swapped-file test.
    if !meta.is_file() || meta.dev() != before.dev() || meta.ino() != before.ino() {
        return Err(BlobError::NotRegular);
    }
    // Known surviving mutant: the owner check is covered only by the root-only ignored test
    // `blob_owned_by_another_uid_is_refused`; an unprivileged run cannot own a file as another uid.
    if meta.uid() != geteuid().as_raw() {
        return Err(BlobError::NotOwned);
    }
    let mode = meta.mode() & 0o7777;
    if mode & !0o600 != 0 {
        return Err(BlobError::TooPermissive { mode });
    }
    read_bounded(&mut file)
}

/// Windows: open without following reparse points, re-check that the opened file is a regular
/// non-reparse file with the identity (length, last-write time; best effort, see the module
/// documentation) of the file that was checked, read (bounded).
#[cfg(windows)]
pub(crate) fn open_and_read(path: &Path, before: &fs::Metadata) -> Result<Vec<u8>, BlobError> {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h): open a reparse point itself instead of
    /// following it. Defined here because no safe crate in the lock file exports it.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || is_reparse_point(&meta)
        || meta.len() != before.len()
        || meta.modified().ok() != before.modified().ok()
    {
        return Err(BlobError::NotRegular);
    }
    read_bounded(&mut file)
}

fn read_bounded(file: &mut File) -> Result<Vec<u8>, BlobError> {
    let mut out = Vec::new();
    Read::take(&mut *file, MAX_BLOB_LEN + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX_BLOB_LEN {
        return Err(BlobError::TooLarge);
    }
    Ok(out)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn good_file(path: &Path) {
        write_blob(path, b"x").unwrap();
    }

    /// Make a FIFO with the external `mkfifo` binary (std cannot, and this crate forbids
    /// unsafe). Returns false, after printing a note, if the binary is not installed, so the
    /// test is skipped instead of failing.
    fn mkfifo(p: &Path) -> bool {
        match std::process::Command::new("mkfifo").arg(p).status() {
            Ok(s) => {
                assert!(s.success(), "mkfifo failed");
                true
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                eprintln!("SKIPPED: the mkfifo binary is not installed");
                false
            }
            Err(e) => panic!("cannot run mkfifo: {e}"),
        }
    }

    /// Needs the `mkfifo` binary; skipped with a message if it is missing.
    #[test]
    fn fifo_reaches_the_open_and_is_refused_without_blocking() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("fifo");
        if !mkfifo(&p) {
            return;
        }
        // The pre-check is bypassed on purpose: this is the swapped-in FIFO case. A blocking
        // open of a FIFO with no writer would hang here.
        let before = fs::symlink_metadata(&p).unwrap();
        assert!(matches!(
            open_and_read(&p, &before),
            Err(BlobError::NotRegular)
        ));
    }

    #[test]
    fn symlink_swapped_in_after_the_check_is_not_regular() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("blob");
        good_file(&p);
        let before = fs::symlink_metadata(&p).unwrap();
        // Swap: the path now is a symlink to a good file; O_NOFOLLOW fails with ELOOP.
        let real = d.path().join("real");
        fs::rename(&p, &real).unwrap();
        symlink(&real, &p).unwrap();
        assert!(matches!(
            open_and_read(&p, &before),
            Err(BlobError::NotRegular)
        ));
    }

    #[test]
    fn different_file_swapped_in_after_the_check_is_not_regular() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("blob");
        good_file(&p);
        let before = fs::symlink_metadata(&p).unwrap();
        let other = d.path().join("other");
        good_file(&other);
        fs::rename(&other, &p).unwrap();
        assert!(matches!(
            open_and_read(&p, &before),
            Err(BlobError::NotRegular)
        ));
    }

    /// Root only: a blob owned by another uid is refused. Ignored by default, because only
    /// root can chown to a different uid; run it as root with `cargo test -- --ignored`.
    #[test]
    #[ignore = "needs root"]
    fn blob_owned_by_another_uid_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("blob");
        good_file(&p);
        rustix::fs::chown(&p, Some(rustix::fs::Uid::from_raw(1)), None).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(read_blob(&p), Err(BlobError::NotOwned)));
    }

    #[test]
    fn dir_sync_failure_after_the_rename_is_reported_and_the_new_blob_is_in_place() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("blob");
        write_blob(&p, b"old").unwrap();
        let failing = |_: &Path| Err(std::io::Error::other("injected fsync failure"));
        let r = write_blob_with(&p, b"new", &failing);
        assert!(matches!(r, Err(BlobError::DirSync(_))), "{r:?}");
        assert_eq!(read_blob(&p).unwrap().as_slice(), b"new");
        // No temp file is left behind.
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn dir_sync_is_called_on_the_blob_directory_after_success() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("blob");
        let seen = std::cell::RefCell::new(Vec::new());
        let record = |dir: &Path| {
            seen.borrow_mut().push(dir.to_path_buf());
            Ok(())
        };
        write_blob_with(&p, b"x", &record).unwrap();
        assert_eq!(*seen.borrow(), vec![d.path().to_path_buf()]);
    }

    /// A file already at the temp name is not ours: it must survive, and the collision is an
    /// `Io` error, never the target's `AlreadyExists`, in both write modes.
    #[test]
    fn temp_name_collision_keeps_the_other_file_and_is_io_not_already_exists() {
        for replace in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("blob");
            let tmp = d.path().join(".blob.tmp-collide");
            fs::write(&tmp, b"someone else").unwrap();
            let r = write_via_temp(&p, b"mine", &sync_dir, replace, &tmp);
            assert!(
                matches!(r, Err(BlobError::Io(_))),
                "replace={replace}: {r:?}"
            );
            assert_eq!(fs::read(&tmp).unwrap(), b"someone else");
            assert!(!p.exists(), "nothing is installed at the target");
        }
    }

    /// An existing target in no-replace mode is still `AlreadyExists`, and only our own temp
    /// file is removed.
    #[test]
    fn existing_target_is_already_exists_and_cleans_only_its_own_temp() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("blob");
        fs::write(&p, b"old").unwrap();
        let tmp = d.path().join(".blob.tmp-mine");
        let r = write_via_temp(&p, b"new", &sync_dir, false, &tmp);
        assert!(matches!(r, Err(BlobError::AlreadyExists)), "{r:?}");
        assert!(!tmp.exists());
        assert_eq!(fs::read(&p).unwrap(), b"old");
    }
}
