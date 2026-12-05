//! The registry file: framing, bounded strict loading and the atomic write.
//!
//! The chain grows with every change and the device list with every pairing, so the file is
//! not bounded by the host-signer blob limit (16 KiB, sized for a 170-byte key file). This
//! module has its own atomic writer, with the same steps as the blob writer (temp file in the
//! same directory, fsync, rename, directory fsync, mode 0600 on Unix) and a 4 MiB cap.
//!
//! ```text
//! file = "GRRG" || version u8 = 1 || record count u32 BE || records (233 each) || device list
//! ```
//!
//! The device list is the exact canonical encoding of [`DeviceList::encode`] to the end of the
//! file, so the digest the head record signs can be recomputed from what is stored.

use crate::{DeviceList, WriterError};
use gentle_remote_registry::{RECORD_LEN, Record, VerifiedHead, verify_chain};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

/// Largest registry file read or written.
pub const MAX_FILE_LEN: u64 = 4 * 1024 * 1024;
const MAGIC: &[u8; 4] = b"GRRG";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 9;

/// A fully verified registry: the chain, its head and the device list the head signs.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub records: Vec<Record>,
    pub head: VerifiedHead,
    pub devices: DeviceList,
}

pub(crate) fn encode_file(records: &[Record], devices: &DeviceList) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(VERSION);
    out.extend_from_slice(&(records.len() as u32).to_be_bytes());
    for r in records {
        out.extend_from_slice(&r.encode());
    }
    out.extend_from_slice(&devices.encode());
    out
}

/// Read and verify the registry at `path`: a regular file (a symlink is refused), strict
/// framing, the full chain, and a device list whose digest equals the head's devices digest.
pub fn load(path: &Path) -> Result<Loaded, WriterError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(WriterError::Missing),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Err(WriterError::NotRegular);
    }
    let mut bytes = Vec::new();
    let mut file = fs::File::open(path)?;
    Read::take(&mut file, MAX_FILE_LEN + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_LEN {
        return Err(WriterError::TooLarge);
    }
    decode_file(&bytes)
}

fn decode_file(bytes: &[u8]) -> Result<Loaded, WriterError> {
    if bytes.len() < HEADER_LEN || &bytes[..4] != MAGIC {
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
    let head = verify_chain(&records)?;
    let devices = DeviceList::decode(list)?;
    if head.devices() != Some(&devices.digest()) {
        return Err(WriterError::DevicesDigestMismatch);
    }
    Ok(Loaded {
        records,
        head,
        devices,
    })
}

/// Atomically write `bytes` to `path`: `replace` renames over it; otherwise the temp file is
/// hard-linked, which fails if anything is at `path` (`AlreadyExists`). `before_install` runs
/// after the temp file is durable and before it is installed (a seam for a failing write);
/// any error before the install removes the temp file and leaves `path` untouched.
pub(crate) fn write_atomic(
    path: &Path,
    bytes: &[u8],
    replace: bool,
    before_install: &dyn Fn(&Path) -> std::io::Result<()>,
) -> Result<(), WriterError> {
    if bytes.len() as u64 > MAX_FILE_LEN {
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
    let staged = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        before_install(&tmp)
    })();
    drop(file); // Windows cannot rename an open file.
    let installed = staged.and_then(|()| {
        if replace {
            fs::rename(&tmp, path)
        } else {
            fs::hard_link(&tmp, path).and_then(|()| fs::remove_file(&tmp).or(Ok(())))
        }
    });
    if let Err(e) = installed {
        let _ = fs::remove_file(&tmp);
        return Err(if !replace && e.kind() == ErrorKind::AlreadyExists {
            WriterError::AlreadyExists
        } else {
            e.into()
        });
    }
    #[cfg(unix)]
    fs::File::open(dir).and_then(|d| d.sync_all())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn a_failed_write_keeps_the_old_file_and_removes_the_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        write_atomic(&path, b"old", true, &|_| Ok(())).unwrap();
        let fail = |_: &Path| Err(std::io::Error::other("disk full"));
        let err = write_atomic(&path, b"new contents", true, &fail).unwrap_err();
        assert!(matches!(err, WriterError::Io(_)), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(names(dir.path()), ["registry.bin"]);
    }

    #[test]
    fn a_failed_create_leaves_nothing_and_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let fail = |_: &Path| Err(std::io::Error::other("disk full"));
        write_atomic(&path, b"x", false, &fail).unwrap_err();
        assert!(names(dir.path()).is_empty());
        write_atomic(&path, b"first", false, &|_| Ok(())).unwrap();
        let err = write_atomic(&path, b"second", false, &|_| Ok(())).unwrap_err();
        assert!(matches!(err, WriterError::AlreadyExists), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(names(dir.path()), ["registry.bin"]);
    }

    #[test]
    fn an_oversized_file_is_refused_before_the_disk_is_touched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let big = vec![0u8; MAX_FILE_LEN as usize + 1];
        let err = write_atomic(&path, &big, true, &|_| Ok(())).unwrap_err();
        assert!(matches!(err, WriterError::TooLarge), "{err:?}");
        assert!(names(dir.path()).is_empty());
        fs::write(&path, &big).unwrap();
        assert!(matches!(load(&path).unwrap_err(), WriterError::TooLarge));
    }
}
