//! The key blob file: 0600, atomic replace, symlinks and wide modes refused.
#![cfg(unix)]

use gentle_remote_host_signer::{BlobError, MAX_BLOB_LEN, read_blob, write_blob, write_blob_new};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

fn mode(p: &std::path::Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[test]
fn written_blob_is_0600_and_round_trips() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    write_blob(&p, b"blob-bytes").unwrap();
    assert_eq!(mode(&p), 0o600);
    assert_eq!(read_blob(&p).unwrap().as_slice(), b"blob-bytes");
}

#[test]
fn write_leaves_no_temp_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    write_blob(&p, b"x").unwrap();
    let names: Vec<_> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("se.blob")]);
}

#[test]
fn replace_is_atomic_and_resets_a_wide_mode() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    write_blob(&p, b"old").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let inode_before = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&p).unwrap());
    write_blob(&p, b"new").unwrap();
    assert_eq!(mode(&p), 0o600);
    assert_eq!(read_blob(&p).unwrap().as_slice(), b"new");
    // A rename installs a new file; an in-place rewrite would keep the inode.
    let inode_after = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&p).unwrap());
    assert_ne!(inode_before, inode_after);
}

#[test]
fn failed_write_leaves_the_old_blob_and_no_temp_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    write_blob(&p, b"old").unwrap();
    // A directory in the way of the rename target makes the final step fail.
    let q = d.path().join("dir");
    fs::create_dir(&q).unwrap();
    assert!(write_blob(&q, b"new").is_err());
    assert_eq!(read_blob(&p).unwrap().as_slice(), b"old");
    let mut names: Vec<_> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, vec!["dir", "se.blob"]);
}

#[test]
fn write_blob_new_creates_0600_and_refuses_an_existing_file_untouched() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    write_blob_new(&p, b"first").unwrap();
    assert_eq!(mode(&p), 0o600);
    assert_eq!(read_blob(&p).unwrap().as_slice(), b"first");
    let r = write_blob_new(&p, b"second");
    assert!(matches!(r, Err(BlobError::AlreadyExists)), "{r:?}");
    assert_eq!(read_blob(&p).unwrap().as_slice(), b"first");
    // No temp file is left behind.
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
}

#[test]
fn write_blob_new_refuses_a_symlink_without_following_it() {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("target");
    fs::write(&target, b"keep").unwrap();
    let link = d.path().join("link");
    symlink(&target, &link).unwrap();
    assert!(matches!(
        write_blob_new(&link, b"new"),
        Err(BlobError::AlreadyExists)
    ));
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
}

#[test]
fn write_into_a_missing_directory_fails() {
    let d = tempfile::tempdir().unwrap();
    assert!(write_blob(&d.path().join("nope").join("se.blob"), b"x").is_err());
}

#[test]
fn missing_file_is_reported_as_missing() {
    let d = tempfile::tempdir().unwrap();
    assert!(matches!(
        read_blob(&d.path().join("absent")),
        Err(BlobError::Missing)
    ));
}

#[test]
fn wider_modes_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    for m in [0o640, 0o604, 0o644, 0o660, 0o666, 0o700, 0o601] {
        write_blob(&p, b"x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(m)).unwrap();
        match read_blob(&p) {
            Err(BlobError::TooPermissive { mode }) => assert_eq!(mode, m),
            other => panic!("mode {m:o}: {other:?}"),
        }
    }
}

#[test]
fn narrower_mode_is_accepted() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    write_blob(&p, b"x").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(read_blob(&p).unwrap().as_slice(), b"x");
}

#[test]
fn symlink_is_refused_even_to_a_good_file() {
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real");
    write_blob(&real, b"x").unwrap();
    let link = d.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(matches!(read_blob(&link), Err(BlobError::NotRegular)));
}

#[test]
fn dangling_symlink_is_refused_not_missing() {
    let d = tempfile::tempdir().unwrap();
    let link = d.path().join("link");
    symlink(d.path().join("gone"), &link).unwrap();
    assert!(matches!(read_blob(&link), Err(BlobError::NotRegular)));
}

#[test]
fn directory_is_refused() {
    let d = tempfile::tempdir().unwrap();
    assert!(matches!(read_blob(d.path()), Err(BlobError::NotRegular)));
}

#[test]
fn oversized_file_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("big");
    // Built with std::fs: write_blob refuses to produce an oversized blob.
    fs::write(&p, vec![0u8; MAX_BLOB_LEN as usize + 1]).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(read_blob(&p), Err(BlobError::TooLarge)));
    write_blob(&p, &vec![0u8; MAX_BLOB_LEN as usize]).unwrap();
    assert_eq!(read_blob(&p).unwrap().len(), MAX_BLOB_LEN as usize);
}

#[test]
fn oversized_write_is_refused_and_leaves_the_old_blob_and_directory_untouched() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    write_blob(&p, b"old").unwrap();
    assert!(matches!(
        write_blob(&p, &vec![0u8; MAX_BLOB_LEN as usize + 1]),
        Err(BlobError::TooLarge)
    ));
    assert_eq!(read_blob(&p).unwrap().as_slice(), b"old");
    let names: Vec<_> = fs::read_dir(d.path()).unwrap().collect();
    assert_eq!(names.len(), 1);
}

#[test]
fn fifo_is_refused_without_blocking() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("fifo");
    // Needs the external `mkfifo` binary (std cannot make a FIFO and this crate forbids
    // unsafe); skipped with a message if it is not installed.
    match std::process::Command::new("mkfifo").arg(&p).status() {
        Ok(s) => assert!(s.success(), "mkfifo failed"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIPPED: the mkfifo binary is not installed");
            return;
        }
        Err(e) => panic!("cannot run mkfifo: {e}"),
    }
    // The lstat pre-check refuses the FIFO before any open, so this proves only the public
    // result. The open step itself (O_NONBLOCK, no hang) is unit-tested in `src/blob.rs`
    // (`fifo_reaches_the_open_and_is_refused_without_blocking`).
    assert!(matches!(read_blob(&p), Err(BlobError::NotRegular)));
}

// `NotOwned` (an `#[ignore = "needs root"]` unit test) and `DirSync` (injected sync) live in
// `src/blob.rs`; the `NotOwned` test only runs as root with `--ignored`.
#[test]
fn own_file_passes_the_owner_check() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("se.blob");
    write_blob(&p, b"mine").unwrap();
    assert_eq!(read_blob(&p).unwrap().as_slice(), b"mine");
}

#[test]
fn writing_over_a_symlink_replaces_the_link_not_its_target() {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("target");
    fs::write(&target, b"keep").unwrap();
    let link = d.path().join("link");
    symlink(&target, &link).unwrap();
    write_blob(&link, b"new").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert_eq!(read_blob(&link).unwrap().as_slice(), b"new");
}
