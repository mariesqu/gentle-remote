//! The mint credential file and the `mint-key` command (ADR-0025, T46b1).
#![cfg(unix)]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use gentle_remote_host::mint_key::{MintKey, Mode, pending_path, run};
use gentle_remote_host_identity::HostIdentityStore;
use gentle_remote_relay::HostIdentity;

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// A host identity file, and the relay host ID it gives.
fn identity(dir: &Path) -> (PathBuf, String) {
    let path = dir.join("identity");
    let keys = HostIdentityStore::new(&path).create().unwrap();
    (
        path,
        HostIdentity::from_keys(keys).relay_host_id().to_owned(),
    )
}

fn enrol_lines(key: &MintKey, host_id: &str) -> String {
    format!(
        "Public key (SEC1, base64url): {pubkey}\nKey ID: {keyid}\nEnrol this Mac on the relay server, over SSH (fill in the <...> values):\n  gentle-remote-issuer enrol --pubkey {pubkey} --sub <SUB> --prof <PROF> --host-id={host_id}\nAdd --org <ORG> if this identity has an organization.\n",
        pubkey = key.pubkey_b64u(),
        keyid = key.keyid(),
    )
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn create_writes_a_private_file_and_prints_the_enrol_line() {
    let dir = private_dir();
    let (id, host) = identity(dir.path());
    let path = dir.path().join("mint-key");
    let out = run(&path, Some(&id), Mode::Create).unwrap();
    let key = MintKey::load(&path).unwrap();
    assert_eq!(
        out,
        format!(
            "Mint credential created: {}\nRelay host ID: {host}\n{}",
            path.display(),
            enrol_lines(&key, &host)
        )
    );
    assert_eq!(mode(&path), 0o600);
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 33);
    assert_eq!(bytes[0], 1);
    // The secret never appears in what is printed.
    assert!(!out.contains(&hex::encode(&bytes[1..])));
    assert_eq!(key.keyid().len(), 43);
    assert_eq!(key.pubkey_b64u().len(), 87);
}

#[test]
fn a_signature_verifies_under_the_enrolled_public_key_and_is_low_s() {
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let path = dir.path().join("mint-key");
    run(&path, Some(&id), Mode::Create).unwrap();
    let key = MintKey::load(&path).unwrap();
    let public = VerifyingKey::from_sec1_bytes(&key.public_sec1()).unwrap();
    for message in [&b""[..], b"a request", &[0xff; 300]] {
        let signature = Signature::from_slice(&key.sign(message)).unwrap();
        assert_eq!(signature.normalize_s(), signature);
        public.verify(message, &signature).unwrap();
        assert!(public.verify(b"another", &signature).is_err());
    }
    assert_eq!(key.public_sec1().len(), 65);
    assert_eq!(key.public_sec1()[0], 4);
    assert!(!format!("{key:?}").contains(&hex::encode(&fs::read(&path).unwrap()[1..])));
}

#[test]
fn two_credentials_differ() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    run(&a, Some(&id), Mode::Create).unwrap();
    run(&b, Some(&id), Mode::Create).unwrap();
    assert_ne!(
        MintKey::load(&a).unwrap().keyid(),
        MintKey::load(&b).unwrap().keyid()
    );
}

#[test]
fn create_refuses_an_existing_file_and_leaves_it_unchanged() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let path = dir.path().join("mint-key");
    fs::write(&path, b"keep").unwrap();
    let error = run(&path, Some(&id), Mode::Create).unwrap_err();
    assert_eq!(
        error,
        format!("refusing to overwrite existing file: {}", path.display())
    );
    assert_eq!(fs::read(&path).unwrap(), b"keep");
    assert!(!pending_path(&path).exists());
}

#[test]
fn create_refuses_a_loose_parent_directory() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let loose = dir.path().join("loose");
    fs::create_dir(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o770)).unwrap();
    let error = run(&loose.join("mint-key"), Some(&id), Mode::Create).unwrap_err();
    assert_eq!(
        error,
        "target directory must exist, be owned by you and not be group- or world-writable"
    );
    assert_eq!(fs::read_dir(&loose).unwrap().count(), 0);
}

#[test]
fn create_and_rotate_need_the_identity_file_and_activate_does_not() {
    let dir = private_dir();
    let path = dir.path().join("mint-key");
    for mode in [Mode::Create, Mode::Rotate] {
        assert_eq!(
            run(&path, None, mode).unwrap_err(),
            "mint-key needs --identity-file to print the relay host ID"
        );
    }
    assert!(!path.exists());
    assert_eq!(
        run(&path, None, Mode::Activate).unwrap_err(),
        format!(
            "no pending rotation: {} does not exist",
            pending_path(&path).display()
        )
    );
}

#[test]
fn an_unknown_identity_file_fails_before_anything_is_written() {
    let dir = private_dir();
    let path = dir.path().join("mint-key");
    let error = run(&path, Some(&dir.path().join("nope")), Mode::Create).unwrap_err();
    assert_eq!(error, "could not load host identity");
    assert!(!path.exists());
}

#[test]
fn a_credential_that_is_not_private_or_not_ours_is_refused() {
    let dir = private_dir();
    let path = dir.path().join("mint-key");
    let (id, _) = identity(dir.path());
    run(&path, Some(&id), Mode::Create).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(MintKey::load(&path).unwrap_err().contains("wider than 600"));
    for bad in [&b""[..], &[1u8; 32][..], &[2u8; 33][..], &[1u8; 34][..]] {
        fs::write(&path, bad).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            MintKey::load(&path).unwrap_err(),
            "the mint credential file is not a valid credential"
        );
    }
    // A scalar of zero is not a key.
    let mut zero = vec![0u8; 33];
    zero[0] = 1;
    fs::write(&path, zero).unwrap();
    assert_eq!(
        MintKey::load(&path).unwrap_err(),
        "the mint credential file is not a valid credential"
    );
    assert!(
        MintKey::load(&dir.path().join("absent"))
            .unwrap_err()
            .contains("does not exist")
    );
}

#[test]
fn rotate_writes_a_second_key_beside_the_first_and_keeps_the_first() {
    let dir = private_dir();
    let (id, host) = identity(dir.path());
    let path = dir.path().join("mint-key");
    run(&path, Some(&id), Mode::Create).unwrap();
    let before = fs::read(&path).unwrap();
    let out = run(&path, Some(&id), Mode::Rotate).unwrap();
    let pending = pending_path(&path);
    assert_eq!(pending, dir.path().join("mint-key.new"));
    let key = MintKey::load(&pending).unwrap();
    assert_eq!(
        out,
        format!(
            "New mint credential written: {}\nRelay host ID: {host}\n{}Once it is enrolled, run: gentle-remote mint-key --mint-key-file {} --activate\n",
            pending.display(),
            enrol_lines(&key, &host),
            path.display()
        )
    );
    assert_eq!(mode(&pending), 0o600);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_ne!(key.keyid(), MintKey::load(&path).unwrap().keyid());
}

#[test]
fn rotate_needs_a_current_key_and_refuses_a_pending_rotation() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let path = dir.path().join("mint-key");
    let error = run(&path, Some(&id), Mode::Rotate).unwrap_err();
    assert_eq!(
        error,
        format!(
            "no mint credential at {}; create it first with mint-key and no --rotate",
            path.display()
        )
    );
    assert!(!pending_path(&path).exists());
    run(&path, Some(&id), Mode::Create).unwrap();
    run(&path, Some(&id), Mode::Rotate).unwrap();
    let pending_bytes = fs::read(pending_path(&path)).unwrap();
    let error = run(&path, Some(&id), Mode::Rotate).unwrap_err();
    assert_eq!(
        error,
        format!(
            "a rotation is already pending: {}; run mint-key --activate, or remove that file to start over",
            pending_path(&path).display()
        )
    );
    assert_eq!(fs::read(pending_path(&path)).unwrap(), pending_bytes);
}

#[test]
fn activate_installs_the_pending_key_and_names_the_old_one_to_revoke() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let path = dir.path().join("mint-key");
    run(&path, Some(&id), Mode::Create).unwrap();
    let old = MintKey::load(&path).unwrap();
    run(&path, Some(&id), Mode::Rotate).unwrap();
    let new = MintKey::load(&pending_path(&path)).unwrap();
    let out = run(&path, None, Mode::Activate).unwrap();
    assert_eq!(
        out,
        format!(
            "Mint credential rotated: {} now holds key {}.\nRestart gentle-remote serve to use it.\nRevoke the old key on the relay server once the new one is enrolled:\n  gentle-remote-issuer revoke --keyid={}\n",
            path.display(),
            new.keyid(),
            old.keyid()
        )
    );
    assert_eq!(MintKey::load(&path).unwrap().keyid(), new.keyid());
    assert_eq!(mode(&path), 0o600);
    assert!(!pending_path(&path).exists());
}

#[test]
fn activate_without_a_pending_key_changes_nothing() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let path = dir.path().join("mint-key");
    run(&path, Some(&id), Mode::Create).unwrap();
    let before = fs::read(&path).unwrap();
    let error = run(&path, None, Mode::Activate).unwrap_err();
    assert_eq!(
        error,
        format!(
            "no pending rotation: {} does not exist",
            pending_path(&path).display()
        )
    );
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn activate_with_an_unreadable_old_key_still_installs_the_new_one() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let path = dir.path().join("mint-key");
    run(&path, Some(&id), Mode::Create).unwrap();
    run(&path, Some(&id), Mode::Rotate).unwrap();
    let new = MintKey::load(&pending_path(&path)).unwrap();
    fs::write(&path, b"garbage").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let out = run(&path, None, Mode::Activate).unwrap();
    assert!(out.contains("The old credential could not be read; find its key ID with: gentle-remote-issuer list\n"), "{out}");
    assert_eq!(MintKey::load(&path).unwrap().keyid(), new.keyid());
}

#[test]
fn a_pending_key_that_is_not_private_is_not_activated() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let path = dir.path().join("mint-key");
    run(&path, Some(&id), Mode::Create).unwrap();
    let before = fs::read(&path).unwrap();
    run(&path, Some(&id), Mode::Rotate).unwrap();
    fs::set_permissions(pending_path(&path), fs::Permissions::from_mode(0o644)).unwrap();
    let error = run(&path, None, Mode::Activate).unwrap_err();
    assert!(error.contains("wider than 600"), "{error}");
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn a_rerun_after_a_partial_activation_says_already_active_and_names_no_key_to_revoke() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let path = dir.path().join("mint-key");
    run(&path, Some(&id), Mode::Create).unwrap();
    run(&path, Some(&id), Mode::Rotate).unwrap();
    // The state a crash leaves between the install and the removal: both files hold the new key.
    fs::copy(pending_path(&path), &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let new = MintKey::load(&path).unwrap();
    let out = run(&path, None, Mode::Activate).unwrap();
    assert_eq!(
        out,
        format!(
            "Mint credential already active: {} holds key {}.\nThe pending file was removed.\nIf the previous key is still enrolled, find its key ID with: gentle-remote-issuer list\n",
            path.display(),
            new.keyid()
        )
    );
    assert!(!out.contains("--keyid"));
    assert!(!pending_path(&path).exists());
    assert_eq!(MintKey::load(&path).unwrap().keyid(), new.keyid());
    // And a second re-run has nothing left to do.
    assert!(
        run(&path, None, Mode::Activate)
            .unwrap_err()
            .starts_with("no pending rotation")
    );
}

#[test]
fn activate_refuses_a_loose_credential_directory_and_changes_nothing() {
    let dir = private_dir();
    let (id, _) = identity(dir.path());
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let path = sub.join("mint-key");
    run(&path, Some(&id), Mode::Create).unwrap();
    run(&path, Some(&id), Mode::Rotate).unwrap();
    let (current, pending) = (
        fs::read(&path).unwrap(),
        fs::read(pending_path(&path)).unwrap(),
    );
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o770)).unwrap();
    let error = run(&path, None, Mode::Activate).unwrap_err();
    assert_eq!(
        error,
        "target directory must exist, be owned by you and not be group- or world-writable"
    );
    assert_eq!(fs::read(&path).unwrap(), current);
    assert_eq!(fs::read(pending_path(&path)).unwrap(), pending);
}
