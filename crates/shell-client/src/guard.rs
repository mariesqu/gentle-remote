use std::fs::symlink_metadata;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use tokio::net::UnixStream;

use crate::Error;

/// The effective uid of this process.
pub fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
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
