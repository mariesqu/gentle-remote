use std::fs::symlink_metadata;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;
use tokio::net::UnixStream;

use crate::Error;

/// The effective uid of this process.
pub fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The ADR-0018 secret path and channel name of one socket path: the channel name `C` is the
/// socket basename on Unix; the secret file is the same stem with `.secret`, in the socket's
/// directory (`s-<h>.sock` and `s-<h>.secret` live together).
pub fn secret_and_channel(socket: &Path) -> Result<(PathBuf, String), Error> {
    let name = socket
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Secret("the socket path has no utf-8 basename".into()))?;
    let stem = name
        .strip_suffix(".sock")
        .ok_or_else(|| Error::Secret("the socket basename does not end in .sock".into()))?;
    let dir = socket
        .parent()
        .ok_or_else(|| Error::Secret("the socket path has no parent directory".into()))?;
    Ok((dir.join(format!("{stem}.secret")), name.to_owned()))
}

/// Reads the per-session secret, with the same safety as the socket checks (ADR-0018): a
/// regular file owned by `uid` whose full permission mode (setuid, setgid and sticky bits
/// included) is exactly 0600, opened with no-follow and non-blocking flags so a symlink or a
/// swap never passes, holding exactly 32 bytes. Anything else fails closed with a typed error;
/// the secret's value never appears in one.
pub fn read_secret(socket: &Path, uid: u32) -> Result<[u8; 32], Error> {
    let (path, _) = secret_and_channel(socket)?;
    read_secret_file(&path, uid)
}

/// The file half of [`read_secret`], for a path already derived with [`secret_and_channel`].
pub fn read_secret_file(path: &Path, uid: u32) -> Result<[u8; 32], Error> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|e| {
            let reason = if e.kind() == std::io::ErrorKind::NotFound {
                "the per-session secret file is missing"
            } else {
                "cannot open the per-session secret (a symlink is refused)"
            };
            Error::Secret(format!("{}: {reason}", path.display()))
        })?;
    // fstat of the open fd: the checks describe the file we actually read, not the path.
    let meta = file
        .metadata()
        .map_err(|_| Error::Secret(format!("{}: cannot stat the open secret", path.display())))?;
    if !meta.is_file() {
        return Err(Error::Secret(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.uid() != uid {
        return Err(Error::Secret(format!(
            "{} owner uid {} is not {uid}",
            path.display(),
            meta.uid()
        )));
    }
    if meta.mode() & 0o7777 != 0o600 {
        return Err(Error::Secret(format!(
            "{} mode {:o} is not 600",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    let mut file = file;
    let mut secret = [0u8; 32];
    file.read_exact(&mut secret)
        .map_err(|_| Error::Secret(format!("{} is shorter than 32 bytes", path.display())))?;
    let mut extra = [0u8; 1];
    if file
        .read(&mut extra)
        .map_err(|_| Error::Secret(format!("{} cannot be read", path.display())))?
        > 0
    {
        return Err(Error::Secret(format!(
            "{} is longer than 32 bytes",
            path.display()
        )));
    }
    Ok(secret)
}

/// Pre-connect check of the socket's filesystem identity: a real socket (not a symlink) owned by
/// `uid` with mode exactly 0600, in a plain directory owned by `uid` with mode exactly 0700.
pub fn check_socket_file(path: &Path, uid: u32) -> Result<(), Error> {
    let meta = symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(Error::Insecure(format!(
            "{} is not a unix socket (symlink or other file type)",
            path.display()
        )));
    }
    if meta.uid() != uid {
        return Err(Error::Insecure(format!(
            "socket owner uid {} is not {uid}",
            meta.uid()
        )));
    }
    if meta.mode() & 0o777 != 0o600 {
        return Err(Error::Insecure(format!(
            "socket mode {:o} is not 600",
            meta.mode() & 0o777
        )));
    }
    let dir = path
        .parent()
        .ok_or_else(|| Error::Insecure("socket path has no parent directory".into()))?;
    let dir_meta = symlink_metadata(dir)?;
    if !dir_meta.file_type().is_dir() {
        return Err(Error::Insecure(format!(
            "{} is not a plain directory",
            dir.display()
        )));
    }
    if dir_meta.uid() != uid {
        return Err(Error::Insecure(format!(
            "socket directory owner uid {} is not {uid}",
            dir_meta.uid()
        )));
    }
    if dir_meta.mode() & 0o777 != 0o700 {
        return Err(Error::Insecure(format!(
            "socket directory mode {:o} is not 700",
            dir_meta.mode() & 0o777
        )));
    }
    Ok(())
}

/// Post-connect check: the process on the other end runs as `uid` (SO_PEERCRED / LOCAL_PEERCRED).
pub fn check_peer(stream: &UnixStream, uid: u32) -> Result<(), Error> {
    let actual = stream.peer_cred()?.uid();
    if actual != uid {
        return Err(Error::PeerMismatch {
            expected: uid,
            actual,
        });
    }
    Ok(())
}
