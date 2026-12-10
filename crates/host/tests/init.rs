#![cfg(unix)]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use gentle_remote_host::{
    init::{Control, Created, init as init_all, init_with as init_with_all},
    mint_key::MintKey,
};
use gentle_remote_host_identity::HostIdentityStore;
use gentle_remote_host_signer::{PassphrasePrompt, PassphraseSigner, SignError, Signer};
use gentle_remote_host_trust::StartCheck;
use zeroize::Zeroizing;

const PHRASE: &str = "correct fixture phrase";

struct Script(Vec<&'static str>);

impl PassphrasePrompt for Script {
    fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
        if self.0.is_empty() {
            return Err(SignError::Cancelled);
        }
        Ok(Zeroizing::new(self.0.remove(0).into()))
    }
}

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The mint credential these tests ask for lives beside the signer.
fn mint_of(signer: &Path) -> PathBuf {
    signer.with_file_name("mint-key")
}

fn init(
    id: &Path,
    signer: &Path,
    registry: &Path,
    prompt: Box<dyn PassphrasePrompt + Send>,
) -> Result<Created, String> {
    init_all(id, signer, registry, Some(&mint_of(signer)), prompt)
}

fn init_with(
    id: &Path,
    signer: &Path,
    registry: &Path,
    prompt: Box<dyn PassphrasePrompt + Send>,
    control: &Control,
) -> Result<Created, String> {
    init_with_all(
        id,
        signer,
        registry,
        Some(&mint_of(signer)),
        prompt,
        control,
    )
}

#[test]
fn init_creates_the_mint_credential_the_owner_enrols() {
    let dir = private_dir();
    let (id, signer, registry, mint) = (
        dir.path().join("id"),
        dir.path().join("signer"),
        dir.path().join("registry"),
        dir.path().join("mint"),
    );
    let created = init_all(
        &id,
        &signer,
        &registry,
        Some(&mint),
        Box::new(Script(vec![PHRASE, PHRASE])),
    )
    .unwrap();
    let key = MintKey::load(&mint).unwrap();
    assert_eq!(created.mint_pubkey, Some(key.pubkey_b64u()));
    assert_eq!(created.mint_keyid, Some(key.keyid()));
    assert_eq!(
        created.report(Some(&mint)),
        format!(
            "Relay host ID: {host}\nRegistry head: 1 {digest}\nMint credential: {path}\n{enrol}",
            host = created.relay_host_id,
            digest = created.digest_prefix,
            path = mint.display(),
            enrol = gentle_remote_host::mint_key::enrol_lines(
                &key.pubkey_b64u(),
                &key.keyid(),
                &created.relay_host_id
            )
        )
    );
    assert_eq!(
        fs::metadata(&mint).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(&mint).unwrap().len(), 33);
    // Distinct from the registry signer and the host identity: separate keys, separate files.
    assert_ne!(fs::read(&mint).unwrap(), fs::read(&signer).unwrap());
    assert!(!format!("{created:?}").contains(PHRASE));
    assert_eq!(
        names(dir.path()),
        ["id", "mint", "registry", "registry.lock", "signer"]
    );
}

#[test]
fn init_without_a_mint_key_file_creates_exactly_what_it_did_before_and_hints() {
    let dir = private_dir();
    let created = init_all(
        &dir.path().join("id"),
        &dir.path().join("signer"),
        &dir.path().join("registry"),
        None,
        Box::new(Script(vec![PHRASE, PHRASE])),
    )
    .unwrap();
    assert_eq!(
        names(dir.path()),
        ["id", "registry", "registry.lock", "signer"]
    );
    assert_eq!(
        (created.mint_pubkey.clone(), created.mint_keyid.clone()),
        (None, None)
    );
    assert_eq!(
        created.report(None),
        format!(
            "Relay host ID: {}\nRegistry head: 1 {}\nRelay passes: create a mint credential with `gentle-remote mint-key` (see docs/runbooks/mint-key.md), or keep using --relay-token-file.\n",
            created.relay_host_id, created.digest_prefix
        )
    );
}

#[test]
fn an_existing_mint_credential_is_refused_unchanged_before_prompting() {
    let dir = private_dir();
    let mint = dir.path().join("mint");
    fs::write(&mint, b"keep").unwrap();
    let error = init_all(
        &dir.path().join("id"),
        &dir.path().join("signer"),
        &dir.path().join("registry"),
        Some(&mint),
        Box::new(Script(vec![])),
    )
    .unwrap_err();
    assert_eq!(
        error,
        format!("refusing to overwrite existing file: {}", mint.display())
    );
    assert_eq!(fs::read(&mint).unwrap(), b"keep");
    assert_eq!(names(dir.path()), ["mint"]);
}

#[test]
fn init_creates_files_that_pairs_start_check_accepts() {
    let dir = private_dir();
    let (id, signer, registry) = (
        dir.path().join("id"),
        dir.path().join("signer"),
        dir.path().join("registry"),
    );
    // Two answers only: the genesis signature reuses the confirmed passphrase.
    let created = init(
        &id,
        &signer,
        &registry,
        Box::new(Script(vec![PHRASE, PHRASE])),
    )
    .unwrap();
    let opened = PassphraseSigner::open(&signer, Box::new(Script(vec![]))).unwrap();
    let start = StartCheck::run(&registry, &opened.public_key()).unwrap();
    assert_eq!(start.head.counter(), created.counter);
    assert_eq!(created.counter, 1);
    assert_eq!(
        created.digest_prefix,
        hex::encode(start.head.digest())[..12]
    );
    let keys = HostIdentityStore::new(&id).load().unwrap();
    let relay = gentle_remote_relay::HostIdentity::from_keys(keys);
    assert_eq!(created.relay_host_id, relay.relay_host_id());
    for path in [&id, &signer, &registry] {
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        assert!(
            !fs::read(path)
                .unwrap()
                .windows(PHRASE.len())
                .any(|w| w == PHRASE.as_bytes())
        );
    }
    assert!(!format!("{created:?}").contains(PHRASE));
    assert_eq!(
        names(dir.path()),
        ["id", "mint-key", "registry", "registry.lock", "signer"]
    );
    let lock = dir.path().join("registry.lock");
    assert_eq!(
        fs::metadata(lock).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn a_busy_registry_keeps_the_other_holders_lock_inode() {
    use std::os::unix::fs::MetadataExt;
    let dir = private_dir();
    let lock = dir.path().join("registry.lock");
    let holder = fs::File::create(&lock).unwrap();
    rustix::fs::flock(
        &holder,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    let inode = fs::metadata(&lock).unwrap().ino();
    let error = init(
        &dir.path().join("id"),
        &dir.path().join("signer"),
        &dir.path().join("registry"),
        Box::new(Script(vec![PHRASE, PHRASE])),
    )
    .unwrap_err();
    assert_eq!(
        error,
        "init failed: could not create approved device registry; the files it created were removed"
    );
    assert_eq!(names(dir.path()), ["registry.lock"]);
    assert_eq!(fs::metadata(&lock).unwrap().ino(), inode);
    drop(holder);
}

#[test]
fn mismatched_confirmation_leaves_no_files() {
    let dir = private_dir();
    let error = init(
        &dir.path().join("id"),
        &dir.path().join("signer"),
        &dir.path().join("registry"),
        Box::new(Script(vec![PHRASE, "another fixture phrase"])),
    )
    .unwrap_err();
    assert_eq!(
        error,
        "init failed: passphrases did not match; no files were created"
    );
    assert!(names(dir.path()).is_empty());
}

#[test]
fn failure_after_signer_creation_removes_only_created_files() {
    let dir = private_dir();
    // A directory at the registry's lock path fails the second step, after the signer exists.
    let blocker = dir.path().join("registry.lock");
    fs::create_dir(&blocker).unwrap();
    let error = init(
        &dir.path().join("id"),
        &dir.path().join("signer"),
        &dir.path().join("registry"),
        Box::new(Script(vec![PHRASE, PHRASE])),
    )
    .unwrap_err();
    assert_eq!(
        error,
        "init failed: could not create approved device registry; the files it created were removed"
    );
    assert_eq!(names(dir.path()), ["registry.lock"]);
    assert!(blocker.is_dir());
}

#[test]
fn existing_targets_are_refused_unchanged_before_prompting() {
    for existing in ["id", "signer", "registry", "mint-key"] {
        let dir = private_dir();
        let path = dir.path().join(existing);
        fs::write(&path, b"trust").unwrap();
        let error = init(
            &dir.path().join("id"),
            &dir.path().join("signer"),
            &dir.path().join("registry"),
            Box::new(Script(vec![])),
        )
        .unwrap_err();
        assert!(
            error.starts_with("refusing to overwrite existing file"),
            "{error}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"trust");
        assert_eq!(names(dir.path()), [existing]);
    }
}

#[test]
fn unwritable_identity_directory_fails_the_identity_step_and_cleans_up() {
    if rustix::process::geteuid().is_root() {
        return; // root ignores directory modes
    }
    let dir = private_dir();
    let identity_dir = dir.path().join("identity-dir");
    fs::create_dir(&identity_dir).unwrap();
    fs::set_permissions(&identity_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let error = init(
        &identity_dir.join("id"),
        &dir.path().join("signer"),
        &dir.path().join("registry"),
        Box::new(Script(vec![PHRASE, PHRASE])),
    )
    .unwrap_err();
    fs::set_permissions(&identity_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        error,
        "init failed: could not create host identity; the files it created were removed"
    );
    // Only the permanent registry lock is kept.
    assert_eq!(names(dir.path()), ["identity-dir", "registry.lock"]);
    assert!(names(&identity_dir).is_empty());
}

struct StopAfterConfirm(Control);

impl PassphrasePrompt for StopAfterConfirm {
    fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
        self.0.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(Zeroizing::new(PHRASE.into()))
    }
}

#[test]
fn stop_request_ends_at_the_next_step_and_cleans_up() {
    let dir = private_dir();
    let control = Control::default();
    let error = init_with(
        &dir.path().join("id"),
        &dir.path().join("signer"),
        &dir.path().join("registry"),
        Box::new(StopAfterConfirm(control.clone())),
        &control,
    )
    .unwrap_err();
    assert_eq!(
        error,
        "init failed: interrupted; the files it created were removed"
    );
    assert!(names(dir.path()).is_empty());
}

#[test]
fn loose_parent_directory_is_refused() {
    for mode in [0o770, 0o707, 0o777] {
        let dir = private_dir();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        let error = init(
            &dir.path().join("id"),
            &dir.path().join("signer"),
            &dir.path().join("registry"),
            Box::new(Script(vec![])),
        )
        .unwrap_err();
        assert!(error.starts_with("target directory must"), "{error}");
        assert!(names(dir.path()).is_empty());
    }
}
