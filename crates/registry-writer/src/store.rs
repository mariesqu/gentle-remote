//! The registry file: framing, bounded strict loading, the writer lock and the atomic write.
//!
//! The chain grows with every change and the device list with every pairing, so the file is
//! not bounded by the host-signer blob limit (16 KiB, sized for a 170-byte key file). This
//! module has its own atomic writer, with the same steps as the blob writer (temp file in the
//! same directory, fsync, rename, directory fsync, mode 0600 on Unix) and a 4 MiB cap for
//! pairings, allowlist edits and rotations. A revocation may go on to 8 MiB (twice the cap),
//! which leaves room for at least ~18,000 further revocations past the cap (a record is 233
//! bytes; each revocation also shrinks the list): bounded, not unlimited. Chain compaction is
//! the real fix and is future work (ADR-0017).
//!
//! ```text
//! file = "GRRG" || version u8 = 2 || record count u32 BE || records (233 each) || device list
//! ```
//!
//! The device list is the exact canonical encoding of [`DeviceList::encode`] to the end of the
//! file, so the digest the head record signs can be recomputed from what is stored.
//!
//! # Platforms
//!
//! Mirrors `gentle-remote-host-signer`'s `blob.rs`, whose helpers are crate-private, so the
//! steps are repeated here.
//!
//! **Unix:** `load` opens the file with `O_NOFOLLOW | O_NONBLOCK` and checks the opened handle
//! (regular file, same device and inode as the `lstat`), so a symlink or FIFO swapped in
//! between the check and the open is refused and cannot block.
//!
//! **Windows (type-checked, not run in any test):** the lock file is opened with
//! `FILE_FLAG_OPEN_REPARSE_POINT` and a reparse point there is refused with `LockPath`. `load` opens with
//! `FILE_FLAG_OPEN_REPARSE_POINT` and requires a regular, non-reparse file with the length and
//! last-write time of the checked file (best effort, as in the blob reader). The directory fsync
//! is a no-op.
//!
//! Creation installs with a hard link (so an existing registry is never replaced): the file
//! system must support hard links, as for the host-signer blob. Without them `create` fails with
//! `Io` and creates nothing. Every change also needs advisory file locks (`<registry>.lock`);
//! where the lock call fails for any reason but contention the writer refuses with
//! `LockUnsupported`.

use crate::{DeviceList, WriterError};
use gentle_remote_registry::{RECORD_LEN, Record, SigningDomain, VerifiedHead};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use rustix::fs::OFlags;
#[cfg(unix)]
use rustix::io::Errno;

/// Largest registry file a pairing, allowlist edit or rotation may produce.
pub const MAX_FILE_LEN: u64 = 4 * 1024 * 1024;
/// Largest registry file read, and the most a revocation may produce: a revocation is exempt
/// from [`MAX_FILE_LEN`] up to twice that (its device list only shrinks, one record is 233
/// bytes), so revocation stays possible for a bounded number of changes past the cap (at least
/// ~18,000), not forever; chain compaction is the real fix.
pub const HARD_MAX_FILE_LEN: u64 = 2 * MAX_FILE_LEN;
#[derive(Clone, Copy, Default)]
pub(crate) enum Format {
    #[default]
    Production,
    #[cfg(feature = "test-support")]
    Fixture,
}

impl Format {
    pub(crate) fn domain(self) -> SigningDomain {
        match self {
            Self::Production => SigningDomain::Production,
            #[cfg(feature = "test-support")]
            Self::Fixture => SigningDomain::Fixture,
        }
    }

    fn magic(self) -> &'static [u8; 4] {
        match self {
            Self::Production => b"GRRG",
            #[cfg(feature = "test-support")]
            Self::Fixture => b"GRTS",
        }
    }

    pub(crate) fn check(self, devices: &DeviceList) -> Result<(), WriterError> {
        match self {
            Self::Production => devices.require_attested(),
            #[cfg(feature = "test-support")]
            Self::Fixture => Ok(()),
        }
    }
}
// No deployed registries: reject version 1; re-pair development devices without migration.
const VERSION: u8 = 2;
const HEADER_LEN: usize = 9;

/// A fully verified registry: the chain, its head and the device list the head signs.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub records: Vec<Record>,
    pub head: VerifiedHead,
    pub devices: DeviceList,
}

/// The framing's record count; `None` if it does not fit (the file caps make that impossible).
fn record_count(n: usize) -> Option<[u8; 4]> {
    u32::try_from(n).ok().map(u32::to_be_bytes)
}

pub(crate) fn encode_file(format: Format, records: &[Record], devices: &DeviceList) -> Vec<u8> {
    let mut out = format.magic().to_vec();
    out.push(VERSION);
    out.extend_from_slice(&record_count(records.len()).expect("record count fits"));
    for r in records {
        out.extend_from_slice(&r.encode());
    }
    out.extend_from_slice(&devices.encode());
    out
}

/// The encoded size of a file with `records` records and `devices`, without signing anything
/// (a record is always `RECORD_LEN` bytes).
pub(crate) fn file_len(records: usize, devices: &DeviceList) -> u64 {
    (HEADER_LEN + records * RECORD_LEN + devices.encode().len()) as u64
}

/// Require `bytes` to be exactly the encoding of `records` and `devices`: the framing and each
/// record's bytes compared, and only the device list decoded. The chain's signatures are not
/// checked again here: `records` were verified by the caller and are compared byte for byte.
pub(crate) fn check_round_trip(
    format: Format,
    bytes: &[u8],
    records: &[Record],
    devices: &DeviceList,
) -> Result<(), WriterError> {
    let bad = || WriterError::Corrupt("encoded registry does not round-trip");
    let chain_end = HEADER_LEN + records.len() * RECORD_LEN;
    if bytes.len() < chain_end
        || &bytes[..4] != format.magic()
        || bytes[4] != VERSION
        || record_count(records.len()).is_none_or(|n| bytes[5..9] != n)
    {
        return Err(bad());
    }
    let same_chain = bytes[HEADER_LEN..chain_end]
        .as_chunks::<RECORD_LEN>()
        .0
        .iter()
        .zip(records)
        .all(|(stored, r)| *stored == r.encode());
    if !same_chain || DeviceList::decode_structural(&bytes[chain_end..])? != *devices {
        return Err(bad());
    }
    Ok(())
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

/// Read and verify the registry at `path`: a regular file (a symlink is refused, also when
/// swapped in after the check), strict framing, the full chain, and a device list whose digest
/// equals the head's devices digest.
pub fn load(path: &Path) -> Result<Loaded, WriterError> {
    Ok(load_with_bytes(path, Format::Production)?.1)
}

/// Read a synthetic test registry. Production loaders always reject this format.
#[cfg(feature = "test-support")]
pub fn load_fixture(path: &Path) -> Result<Loaded, WriterError> {
    Ok(load_with_bytes(path, Format::Fixture)?.1)
}

/// `load`, also returning the exact bytes that were verified.
pub(crate) fn load_with_bytes(
    path: &Path,
    format: Format,
) -> Result<(Vec<u8>, Loaded), WriterError> {
    let bytes = read_registry(path)?;
    let loaded = decode_file(&bytes, format)?;
    Ok((bytes, loaded))
}

/// Verify registry bytes exactly as `load` does (production format), without touching the
/// file: pair with [`read_registry`] to hash the very bytes that are verified.
pub fn load_bytes(bytes: &[u8]) -> Result<Loaded, WriterError> {
    decode_file(bytes, Format::Production)
}

/// The registry file's bytes (bounded), after the regular-file, no-follow and non-blocking
/// checks of `load` (a FIFO or symlink is `NotRegular`, and nothing blocks), with no decoding
/// or verification.
pub fn read_registry(path: &Path) -> Result<Vec<u8>, WriterError> {
    let before = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(WriterError::Missing),
        Err(e) => return Err(e.into()),
    };
    if !before.file_type().is_file() || is_reparse_point(&before) {
        return Err(WriterError::NotRegular);
    }
    read_checked(path, &before)
}

/// Open `path` without following symlinks or blocking, check that it is the very file `before`
/// described and regular, and read it (bounded). Separate from `load` so a FIFO or a swapped
/// symlink can reach it in tests.
#[cfg(unix)]
pub(crate) fn read_checked(path: &Path, before: &fs::Metadata) -> Result<Vec<u8>, WriterError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let flags = i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())
        .map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
    let mut file = match OpenOptions::new().read(true).custom_flags(flags).open(path) {
        Ok(f) => f,
        // A symlink swapped in after the check.
        Err(e) if e.raw_os_error() == Some(Errno::LOOP.raw_os_error()) => {
            return Err(WriterError::NotRegular);
        }
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.dev() != before.dev() || meta.ino() != before.ino() {
        return Err(WriterError::NotRegular);
    }
    read_bounded(&mut file)
}

/// Windows: open without following reparse points; the opened file must be a regular
/// non-reparse file with the length and last-write time of the checked one (best effort).
#[cfg(windows)]
pub(crate) fn read_checked(path: &Path, before: &fs::Metadata) -> Result<Vec<u8>, WriterError> {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h): open a reparse point itself instead of
    /// following it.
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
        return Err(WriterError::NotRegular);
    }
    read_bounded(&mut file)
}

fn read_bounded(file: &mut File) -> Result<Vec<u8>, WriterError> {
    let mut bytes = Vec::new();
    Read::take(&mut *file, HARD_MAX_FILE_LEN + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > HARD_MAX_FILE_LEN {
        return Err(WriterError::TooLarge);
    }
    Ok(bytes)
}

fn decode_file(bytes: &[u8], format: Format) -> Result<Loaded, WriterError> {
    if bytes.len() < HEADER_LEN || &bytes[..4] != format.magic() {
        return Err(WriterError::Corrupt("bad magic or length"));
    }
    if bytes[4] != VERSION {
        return Err(WriterError::Corrupt("unsupported version"));
    }
    let count = u32::from_be_bytes(bytes[5..9].try_into().expect("4 bytes")) as usize;
    let body = &bytes[HEADER_LEN..];
    if count == 0 || count > body.len() / RECORD_LEN {
        return Err(WriterError::Corrupt("bad record count"));
    }
    let (chain, list) = body.split_at(count * RECORD_LEN);
    let records = chain
        .as_chunks::<RECORD_LEN>()
        .0
        .iter()
        .map(|c| Record::decode(c))
        .collect::<Result<Vec<_>, _>>()?;
    let head = format.domain().verify(None, &records)?;
    let devices = DeviceList::decode_structural(list)?;
    if head.devices() != Some(&devices.digest()) {
        return Err(WriterError::DevicesDigestMismatch);
    }
    format.check(&devices)?;
    Ok(Loaded {
        records,
        head,
        devices,
    })
}

/// Fsync a directory so a rename in it survives a crash. Unix only; a no-op elsewhere.
#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir).and_then(|d| d.sync_all())
}

#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// The writer lock file next to the registry: `<registry>.lock`.
fn lock_path(path: &Path) -> Result<PathBuf, WriterError> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::from(ErrorKind::InvalidInput))?;
    let mut lock = name.to_owned();
    lock.push(".lock");
    Ok(path.with_file_name(lock))
}

/// Open (creating, mode 0600 on Unix, never following a symlink or reparse point, never
/// blocking on Unix) the lock file.
/// The file is never removed: removing a lock file others may have open would let two writers
/// lock two different files.
pub(crate) fn open_lock(path: &Path) -> Result<fd_lock::RwLock<File>, WriterError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())
            .map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
        opts.mode(0o600).custom_flags(flags);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h): open a reparse point itself instead of
        /// following it; it is then refused below.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let lock = lock_path(path)?;
    let file = match opts.open(&lock) {
        Ok(f) => f,
        // A symlink (O_NOFOLLOW gives ELOOP), a directory (EISDIR) or anything else that is
        // not a regular file is a lock path problem, not a generic I/O error.
        Err(e) => {
            let odd = fs::symlink_metadata(&lock)
                .is_ok_and(|m| !m.file_type().is_file() || is_reparse_point(&m));
            return Err(if odd { WriterError::LockPath } else { e.into() });
        }
    };
    // A FIFO opens (without blocking); it is still not a lock file.
    let meta = file.metadata()?;
    if !meta.is_file() || is_reparse_point(&meta) {
        return Err(WriterError::LockPath);
    }
    Ok(fd_lock::RwLock::new(file))
}

/// Contention is `Busy`; any other failure to lock (typically a file system without advisory
/// locks) is `LockUnsupported`.
pub(crate) fn lock_error(e: std::io::Error) -> WriterError {
    if e.kind() == ErrorKind::WouldBlock {
        WriterError::Busy
    } else {
        WriterError::LockUnsupported(e)
    }
}

/// Take the exclusive lock without waiting; `Busy` if another writer holds it. The lock is
/// released when the guard is dropped (or the process ends).
pub(crate) fn try_lock(
    lock: &mut fd_lock::RwLock<File>,
) -> Result<fd_lock::RwLockWriteGuard<'_, File>, WriterError> {
    lock.try_write().map_err(lock_error)
}

/// Atomically write `bytes` to `path`: `replace` renames over it; otherwise the temp file is
/// hard-linked, which fails if anything is at `path` (`AlreadyExists`). `before_install` runs
/// after the temp file is durable and immediately before it is installed (a seam for a failing
/// write, and the place the writer re-checks that the registry is unchanged); any error before
/// the install removes the temp file and leaves `path` untouched. `sync` fsyncs the directory
/// after the install: its failure is returned as `Installed::NotDurable`, and the new file IS
/// in place (the caller turns it into `DirSync` with the result it holds).
pub(crate) fn write_atomic(
    path: &Path,
    bytes: &[u8],
    replace: bool,
    sync: &dyn Fn(&Path) -> std::io::Result<()>,
    before_install: &dyn Fn(&Path) -> Result<(), WriterError>,
) -> Result<Installed, WriterError> {
    if bytes.len() as u64 > HARD_MAX_FILE_LEN {
        return Err(WriterError::TooLarge);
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

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.open(&tmp)?;
    let staged = (|| -> Result<(), WriterError> {
        file.write_all(bytes)?;
        file.sync_all()?;
        before_install(&tmp)
    })();
    drop(file); // Windows cannot rename an open file.
    let installed = staged.and_then(|()| {
        let r = if replace {
            fs::rename(&tmp, path)
        } else {
            fs::hard_link(&tmp, path).and_then(|()| fs::remove_file(&tmp).or(Ok(())))
        };
        r.map_err(|e| {
            if !replace && e.kind() == ErrorKind::AlreadyExists {
                WriterError::AlreadyExists
            } else {
                e.into()
            }
        })
    });
    if let Err(e) = installed {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(match sync(dir) {
        Ok(()) => Installed::Durable,
        Err(e) => Installed::NotDurable(e),
    })
}

/// The file was installed. It cannot be silently dropped: the directory fsync outcome must be
/// looked at.
#[must_use]
#[derive(Debug)]
pub(crate) enum Installed {
    /// Installed and the directory fsync succeeded.
    Durable,
    /// Installed, but the directory fsync failed: the change may not survive a crash.
    NotDurable(std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `is_reparse_point` is compiled on every platform; on Unix only a symlink counts.
    #[cfg(unix)]
    #[test]
    fn is_reparse_point_is_false_for_a_regular_file_and_true_for_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f");
        fs::write(&f, b"x").unwrap();
        let l = dir.path().join("l");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(!is_reparse_point(&fs::symlink_metadata(&f).unwrap()));
        assert!(!is_reparse_point(&fs::metadata(&l).unwrap()));
        assert!(is_reparse_point(&fs::symlink_metadata(&l).unwrap()));
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn ok_sync(_: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn ok_check(_: &Path) -> Result<(), WriterError> {
        Ok(())
    }

    /// A write that must succeed with a durable directory.
    fn put(path: &Path, bytes: &[u8], replace: bool) {
        let r = write_atomic(path, bytes, replace, &ok_sync, &ok_check).unwrap();
        assert!(matches!(r, Installed::Durable), "{r:?}");
    }

    /// Make a FIFO with the external `mkfifo` binary (std cannot, and this crate forbids
    /// unsafe). False, after a note, if the binary is not installed: the test is skipped.
    #[cfg(unix)]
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

    /// The lstat pre-check is bypassed on purpose: this is the FIFO swapped in after the check.
    /// A blocking open of a FIFO with no writer would hang here.
    #[cfg(unix)]
    #[test]
    fn a_fifo_reaches_the_open_and_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("registry.bin");
        if !mkfifo(&p) {
            return;
        }
        let before = fs::symlink_metadata(&p).unwrap();
        let err = read_checked(&p, &before).unwrap_err();
        assert!(matches!(err, WriterError::NotRegular), "{err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_or_other_file_swapped_in_after_the_check_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("registry.bin");
        fs::write(&p, b"x").unwrap();
        let before = fs::symlink_metadata(&p).unwrap();
        assert_eq!(read_checked(&p, &before).unwrap(), b"x");
        // Another file at the path: different inode.
        let other = dir.path().join("other");
        fs::write(&other, b"y").unwrap();
        fs::rename(&other, &p).unwrap();
        let err = read_checked(&p, &before).unwrap_err();
        assert!(matches!(err, WriterError::NotRegular), "{err:?}");
        // A symlink at the path: O_NOFOLLOW refuses it.
        let real = dir.path().join("real");
        fs::rename(&p, &real).unwrap();
        std::os::unix::fs::symlink(&real, &p).unwrap();
        let err = read_checked(&p, &before).unwrap_err();
        assert!(matches!(err, WriterError::NotRegular), "{err:?}");
    }

    #[test]
    fn only_contention_is_busy_any_other_lock_failure_is_unsupported() {
        let busy = lock_error(std::io::Error::from(ErrorKind::WouldBlock));
        assert!(matches!(busy, WriterError::Busy), "{busy:?}");
        for kind in [
            ErrorKind::Unsupported,
            ErrorKind::PermissionDenied,
            ErrorKind::Other,
        ] {
            let e = lock_error(std::io::Error::from(kind));
            assert!(matches!(e, WriterError::LockUnsupported(_)), "{e:?}");
        }
    }

    #[test]
    fn a_failed_write_keeps_the_old_file_and_removes_the_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        put(&path, b"old", true);
        let fail = |_: &Path| Err(WriterError::Io(std::io::Error::other("disk full")));
        let err = write_atomic(&path, b"new contents", true, &ok_sync, &fail).unwrap_err();
        assert!(matches!(err, WriterError::Io(_)), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(names(dir.path()), ["registry.bin"]);
    }

    #[test]
    fn a_failed_create_leaves_nothing_and_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let fail = |_: &Path| Err(WriterError::Io(std::io::Error::other("disk full")));
        write_atomic(&path, b"x", false, &ok_sync, &fail).unwrap_err();
        assert!(names(dir.path()).is_empty());
        put(&path, b"first", false);
        let err = write_atomic(&path, b"second", false, &ok_sync, &ok_check).unwrap_err();
        assert!(matches!(err, WriterError::AlreadyExists), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(names(dir.path()), ["registry.bin"]);
    }

    #[test]
    fn a_directory_sync_failure_means_the_new_file_is_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        put(&path, b"old", true);
        let fail = |_: &Path| Err(std::io::Error::other("injected fsync failure"));
        for replace in [true, false] {
            let target = if replace {
                path.clone()
            } else {
                dir.path().join("fresh.bin")
            };
            let Installed::NotDurable(failure) =
                write_atomic(&target, b"new", replace, &fail, &ok_check).unwrap()
            else {
                panic!("the directory sync failure was dropped");
            };
            assert_eq!(failure.to_string(), "injected fsync failure");
            assert_eq!(fs::read(&target).unwrap(), b"new");
        }
        assert_eq!(names(dir.path()), ["fresh.bin", "registry.bin"]);
    }

    /// A two-record registry's loaded state and its exact file bytes.
    fn two_records() -> (Loaded, Vec<u8>) {
        use crate::{Change, Device, RegistryWriter};
        use gentle_remote_host_signer::{Signer, SoftwareSigner};
        use gentle_remote_pairing::{
            ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let signer = SoftwareSigner::generate();
        let mut w = RegistryWriter::create(&path, &signer, DeviceList::default())
            .unwrap()
            .0;
        let key = SoftwareSigner::generate().public_key();
        let device = Device::new(
            TrustedDevice {
                device_key: crate::registry_keys::device_key(&key),
                approval_key: ApprovalKey::from_sec1(&key).unwrap(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new("a").unwrap(),
                attestation_verified: true,
            },
            vec![],
        )
        .unwrap();
        w.apply(Change::Pair(device)).unwrap();
        let loaded = load(&path).unwrap();
        let bytes = fs::read(&path).unwrap();
        (loaded, bytes)
    }

    #[test]
    fn the_round_trip_check_accepts_the_exact_encoding_and_refuses_each_deviation() {
        let (l, good) = two_records();
        let check = |b: &[u8]| check_round_trip(Format::Production, b, &l.records, &l.devices);
        check(&good).unwrap();
        let chain_end = HEADER_LEN + l.records.len() * RECORD_LEN;
        let corrupt = |e: WriterError| {
            assert!(
                matches!(e, WriterError::Corrupt(m) if m.contains("round-trip")),
                "{e:?}"
            );
        };

        // Short buffer: the chain is cut off.
        corrupt(check(&good[..chain_end - 1]).unwrap_err());
        corrupt(check(&[]).unwrap_err());
        // Bad magic.
        let mut b = good.clone();
        b[0] ^= 1;
        corrupt(check(&b).unwrap_err());
        // Bad version.
        let mut b = good.clone();
        b[4] = VERSION + 1;
        corrupt(check(&b).unwrap_err());
        // Bad count.
        let mut b = good.clone();
        b[8] ^= 1;
        corrupt(check(&b).unwrap_err());
        // A record's bytes differ (last byte of the last record, and first of the first).
        for at in [chain_end - 1, HEADER_LEN] {
            let mut b = good.clone();
            b[at] ^= 1;
            corrupt(check(&b).unwrap_err());
        }
        // The device list does not decode.
        let mut b = good[..chain_end].to_vec();
        b.push(0xff);
        let e = check(&b).unwrap_err();
        assert!(matches!(e, WriterError::BadList(_)), "{e:?}");
        // The device list decodes but is not the one signed (the empty list).
        let mut b = good[..chain_end].to_vec();
        b.extend_from_slice(&DeviceList::default().encode());
        corrupt(check(&b).unwrap_err());
    }

    #[test]
    fn the_check_before_install_runs_after_the_temp_is_durable_and_can_veto() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        put(&path, b"old", true);
        let veto = |tmp: &Path| {
            assert_eq!(fs::read(tmp).unwrap(), b"new", "temp file complete");
            Err(WriterError::Conflict)
        };
        let err = write_atomic(&path, b"new", true, &ok_sync, &veto).unwrap_err();
        assert!(matches!(err, WriterError::Conflict), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(names(dir.path()), ["registry.bin"]);
    }

    #[test]
    fn an_oversized_file_is_refused_before_the_disk_is_touched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let big = vec![0u8; HARD_MAX_FILE_LEN as usize + 1];
        let err = write_atomic(&path, &big, true, &ok_sync, &ok_check).unwrap_err();
        assert!(matches!(err, WriterError::TooLarge), "{err:?}");
        assert!(names(dir.path()).is_empty());
        fs::write(&path, &big).unwrap();
        assert!(matches!(load(&path).unwrap_err(), WriterError::TooLarge));
    }
}
