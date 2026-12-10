//! `gentle-remote init`: create the trust files `pair` requires and the relay-pass credential
//! `serve` mints with, never replacing any.
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use gentle_remote_host_identity::{HostIdentityStore, IdentityError};
use gentle_remote_host_signer::{BlobError, PassphrasePrompt, PassphraseSigner, SignError, Signer};
use gentle_remote_host_trust::StartCheck;
use gentle_remote_registry_writer::{DeviceList, RegistryWriter, WriterError};
use gentle_remote_relay::HostIdentity;
use zeroize::Zeroizing;

use crate::mint_key::MintKey;

/// What the owner needs next: the relay host ID and the mint credential's public key to enrol,
/// and the genesis head.
#[derive(Debug)]
pub struct Created {
    pub relay_host_id: String,
    /// The mint credential's public key, unpadded base64url SEC1: what `enrol --pubkey` takes.
    /// `None` when `init` was not asked for a mint credential.
    pub mint_pubkey: Option<String>,
    pub mint_keyid: Option<String>,
    pub counter: u64,
    pub digest_prefix: String,
}

impl Created {
    /// What `init` prints. `mint_key_file` is the credential it was asked to create, if any; with
    /// none, the output is what it always was plus one hint line.
    pub fn report(&self, mint_key_file: Option<&Path>) -> String {
        let head = format!(
            "Relay host ID: {}\nRegistry head: {} {}\n",
            self.relay_host_id, self.counter, self.digest_prefix
        );
        match (mint_key_file, &self.mint_pubkey, &self.mint_keyid) {
            (Some(path), Some(pubkey), Some(keyid)) => format!(
                "{head}Mint credential: {}\n{}",
                path.display(),
                crate::mint_key::enrol_lines(pubkey, keyid, &self.relay_host_id)
            ),
            _ => format!(
                "{head}Relay passes: create a mint credential with `gentle-remote mint-key` (see docs/runbooks/mint-key.md), or keep using --relay-token-file.\n"
            ),
        }
    }
}

/// `create` asks twice (passphrase, confirmation); the registry genesis signature asks once
/// more. Answer that last request with the just-confirmed passphrase instead of a third prompt.
struct ConfirmedOnce {
    inner: Box<dyn PassphrasePrompt + Send>,
    asked: u8,
    first: Option<Zeroizing<String>>,
}

impl PassphrasePrompt for ConfirmedOnce {
    fn passphrase(&mut self, purpose: &str) -> Result<Zeroizing<String>, SignError> {
        if self.asked >= 2 {
            return self.first.clone().ok_or(SignError::Cancelled);
        }
        let answer = self.inner.passphrase(purpose)?;
        if self.asked == 0 {
            self.first = Some(answer.clone());
        }
        self.asked += 1;
        Ok(answer)
    }
}

#[cfg(unix)]
pub(crate) fn check_parent(path: &Path) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;
    const BAD: &str =
        "target directory must exist, be owned by you and not be group- or world-writable";
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let meta = fs::metadata(dir).map_err(|_| BAD)?;
    let owner = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o022 != 0 {
        return Err(BAD);
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn check_parent(_: &Path) -> Result<(), &'static str> {
    Err("init requires Unix directory permissions")
}

/// Shared between the blocking worker and its parent: the stop request and the paths this
/// run created, so the parent can still clean up after a worker panic.
#[derive(Clone, Default)]
pub struct Control {
    pub stop: Arc<AtomicBool>,
    pub created: Arc<Mutex<Vec<PathBuf>>>,
    /// Test seam: runs before the identity file is created and may fail the step.
    #[cfg(test)]
    identity_hook: Option<Arc<IdentityHook>>,
    /// Test seam: replaces `RegistryWriter::create` .
    #[cfg(test)]
    registry_hook: Option<Arc<RegistryHook>>,
    /// Test seam: runs right after the mint credential is created.
    #[cfg(test)]
    mint_hook: Option<Arc<MintHook>>,
}

#[cfg(test)]
type MintHook = dyn Fn(&Control) + Send + Sync;

#[cfg(test)]
type IdentityHook = dyn Fn(&Control) -> Result<(), IdentityError> + Send + Sync;
#[cfg(test)]
type RegistryHook = dyn Fn(&Control) -> Result<(), WriterError> + Send + Sync;

impl Control {
    fn record(&self, f: impl FnOnce(&mut Vec<PathBuf>)) {
        f(&mut self.created.lock().unwrap_or_else(PoisonError::into_inner));
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Remove only what this invocation created, once, and say what was and was not removed.
    pub fn cleanup(&self) -> String {
        let created =
            std::mem::take(&mut *self.created.lock().unwrap_or_else(PoisonError::into_inner));
        let (mut removed, mut failed) = (Vec::new(), Vec::new());
        for path in &created {
            let shown = path.display().to_string();
            match fs::remove_file(path) {
                Ok(()) => removed.push(shown),
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(_) => failed.push(shown),
            }
        }
        match (created.is_empty(), failed.is_empty()) {
            (true, _) => "no files were created".into(),
            (_, true) => "the files it created were removed".into(),
            _ if removed.is_empty() => format!("could not remove: {}", failed.join(", ")),
            _ => format!(
                "could not remove: {} (removed: {})",
                failed.join(", "),
                removed.join(", ")
            ),
        }
    }
}

/// A signer whose only failure is the directory sync is already in place and ours to remove.
fn track_signer_failure(created: &mut Vec<PathBuf>, path: &Path, error: &SignError) {
    if matches!(error, SignError::KeyFile(BlobError::DirSync(_))) {
        created.push(path.to_owned());
    }
}

/// An identity whose only failure is the directory sync is already in place.
fn track_identity_failure(created: &mut Vec<PathBuf>, path: &Path, error: &IdentityError) {
    if matches!(error, IdentityError::DirSync(_)) {
        created.push(path.to_owned());
    }
}

/// A credential whose only failure is the directory sync is already in place.
fn track_mint_failure(created: &mut Vec<PathBuf>, path: &Path, error: &BlobError) {
    if matches!(error, BlobError::DirSync(_)) {
        created.push(path.to_owned());
    }
}

const LEFT_BEHIND: &str = "could not create approved device registry; a file at the registry path was left behind (it may belong to another process)";

fn create_registry(
    path: &Path,
    signer: &PassphraseSigner,
    control: &Control,
) -> Result<(), WriterError> {
    #[cfg(test)]
    if let Some(hook) = &control.registry_hook {
        return hook(control);
    }
    let _ = control;
    RegistryWriter::create(path, signer, DeviceList::default()).map(|_| ())
}

fn create_identity(
    path: &Path,
    control: &Control,
) -> Result<gentle_remote_host_identity::HostIdentity, IdentityError> {
    #[cfg(test)]
    if let Some(hook) = &control.identity_hook {
        hook(control)?;
    }
    let _ = control;
    HostIdentityStore::new(path).create()
}

pub fn init(
    identity_file: &Path,
    signer_file: &Path,
    registry_file: &Path,
    mint_key_file: Option<&Path>,
    prompt: Box<dyn PassphrasePrompt + Send>,
) -> Result<Created, String> {
    init_with(
        identity_file,
        signer_file,
        registry_file,
        mint_key_file,
        prompt,
        &Control::default(),
    )
}

/// `init` with a stop flag checked at each step boundary and a shared list of created paths.
pub fn init_with(
    identity_file: &Path,
    signer_file: &Path,
    registry_file: &Path,
    mint_key_file: Option<&Path>,
    prompt: Box<dyn PassphrasePrompt + Send>,
    control: &Control,
) -> Result<Created, String> {
    let targets = [identity_file, signer_file, registry_file]
        .into_iter()
        .chain(mint_key_file);
    for path in targets {
        check_parent(path)?;
        match fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(format!(
                    "refusing to overwrite existing file: {}",
                    path.display()
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err("could not inspect target path".into()),
        }
    }
    create_all(
        identity_file,
        signer_file,
        registry_file,
        mint_key_file,
        prompt,
        control,
    )
    .map_err(|reason| format!("init failed: {reason}; {}", control.cleanup()))
}

fn create_all(
    identity_file: &Path,
    signer_file: &Path,
    registry_file: &Path,
    mint_key_file: Option<&Path>,
    prompt: Box<dyn PassphrasePrompt + Send>,
    control: &Control,
) -> Result<Created, &'static str> {
    const STOPPED: &str = "interrupted";
    if control.stopped() {
        return Err(STOPPED);
    }
    let prompt = ConfirmedOnce {
        inner: prompt,
        asked: 0,
        first: None,
    };
    let signer = PassphraseSigner::create(signer_file, Box::new(prompt)).map_err(|e| {
        control.record(|created| track_signer_failure(created, signer_file, &e));
        match e {
            SignError::PassphraseMismatch => "passphrases did not match",
            SignError::PassphraseTooShort => "passphrase is too short",
            SignError::Cancelled => "passphrase prompt cancelled",
            _ => "could not create registry signer",
        }
    })?;
    control.record(|created| created.push(signer_file.to_owned()));
    if control.stopped() {
        return Err(STOPPED);
    }
    // The `<registry>.lock` file is never tracked or removed: the writer creates it (0600) and
    // keeps it for good, and unlinking it while another writer holds it would break mutual
    // exclusion. Leftover from a failed run, it is harmless and never blocks a retry.
    // Ownership of the registry file. `RegistryWriter::create_with` (registry-writer
    // writer.rs) ends with `write_atomic(..)?`, after which nothing can fail: every `?` there
    // runs before the hard-link install, and `write_atomic` (store.rs) reports a failed
    // directory fsync after the install as `Installed::NotDurable`, which becomes
    // `WriterError::DirSync`. So DirSync is the only error with our file in place; for any
    // other error a file at the path was made by someone else, and we leave it.
    create_registry(registry_file, &signer, control).map_err(|e| {
        if matches!(e, WriterError::DirSync { .. }) {
            control.record(|created| created.push(registry_file.to_owned()));
            "could not create approved device registry"
        } else if fs::symlink_metadata(registry_file).is_ok() {
            LEFT_BEHIND
        } else {
            "could not create approved device registry"
        }
    })?;
    control.record(|created| created.push(registry_file.to_owned()));
    let start = StartCheck::run(registry_file, &signer.public_key())
        .map_err(|_| "created registry failed verification")?;
    if control.stopped() {
        return Err(STOPPED);
    }
    let keys = create_identity(identity_file, control).map_err(|e| {
        control.record(|created| track_identity_failure(created, identity_file, &e));
        "could not create host identity"
    })?;
    control.record(|created| created.push(identity_file.to_owned()));
    if control.stopped() {
        return Err(STOPPED);
    }
    let mint = match mint_key_file {
        Some(path) => {
            let key = MintKey::create_new(path).map_err(|e| {
                control.record(|created| track_mint_failure(created, path, &e));
                "could not create mint credential"
            })?;
            control.record(|created| created.push(path.to_owned()));
            Some(key)
        }
        None => None,
    };
    #[cfg(test)]
    if let Some(hook) = &control.mint_hook {
        hook(control);
    }
    // An interrupt during the final step still ends in cleanup and a non-zero exit.
    if control.stopped() {
        return Err(STOPPED);
    }
    Ok(Created {
        relay_host_id: HostIdentity::from_keys(keys).relay_host_id().to_owned(),
        mint_pubkey: mint.as_ref().map(MintKey::pubkey_b64u),
        mint_keyid: mint.as_ref().map(MintKey::keyid),
        counter: start.head.counter(),
        digest_prefix: hex::encode(start.head.digest())[..12].to_owned(),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use gentle_remote_host_signer::SoftwareSigner;
    use std::os::unix::fs::PermissionsExt;

    fn failing_registry(
        hook: impl Fn(&Control) -> Result<(), WriterError> + Send + Sync + 'static,
    ) -> Control {
        Control {
            registry_hook: Some(Arc::new(hook)),
            ..Control::default()
        }
    }

    const REGISTRY_FAILED: &str =
        "init failed: could not create approved device registry; the files it created were removed";

    /// Open the lock the way a writer does (creating it, private) and hold it.
    fn hold_lock(lock: &Path) -> fs::File {
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(lock)
            .unwrap();
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
        file
    }

    #[test]
    fn a_registry_failure_keeps_the_lock_so_init_can_be_rerun() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("registry.lock");
        let inode = Arc::new(Mutex::new(0));
        let control = failing_registry({
            let (lock, inode) = (lock.clone(), inode.clone());
            move |_| {
                let held = hold_lock(&lock);
                *inode.lock().unwrap() = held.metadata().unwrap().ino();
                Err(WriterError::Busy)
            }
        });
        assert_eq!(run_init(dir.path(), &control).unwrap_err(), REGISTRY_FAILED);
        // The other holder's lock inode survives the rollback, and nothing else does.
        assert_eq!(left(dir.path()), ["registry.lock"]);
        assert_eq!(fs::metadata(&lock).unwrap().ino(), *inode.lock().unwrap());
        assert_eq!(fs::metadata(&lock).unwrap().mode() & 0o777, 0o600);
        // A lock left behind never blocks a retry.
        run_init(dir.path(), &Control::default()).unwrap();
        assert_eq!(
            left(dir.path()),
            ["id", "mint", "registry", "registry.lock", "signer"]
        );
    }

    #[test]
    fn a_registry_dirsync_failure_records_the_installed_registry() {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("registry");
        let control = failing_registry(move |_| {
            fs::write(&registry, b"installed").unwrap();
            let other = tempfile::tempdir().unwrap();
            let (_, applied) = RegistryWriter::create(
                &other.path().join("r"),
                &SoftwareSigner::generate(),
                DeviceList::default(),
            )
            .unwrap();
            Err(WriterError::DirSync {
                source: std::io::Error::other("fsync"),
                applied: Box::new(applied),
            })
        });
        assert_eq!(run_init(dir.path(), &control).unwrap_err(), REGISTRY_FAILED);
        assert!(left(dir.path()).is_empty());
    }

    #[test]
    fn a_foreign_registry_is_left_behind_and_reported_as_such() {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("registry");
        let theirs = registry.clone();
        let control = failing_registry(move |_| {
            fs::write(&theirs, b"foreign").unwrap();
            Err(WriterError::AlreadyExists)
        });
        assert_eq!(
            run_init(dir.path(), &control).unwrap_err(),
            format!("init failed: {LEFT_BEHIND}; the files it created were removed")
        );
        assert_eq!(fs::read(&registry).unwrap(), b"foreign");
        assert_eq!(left(dir.path()), ["registry"]);
    }

    #[test]
    fn a_signer_that_failed_only_its_directory_sync_is_removed() {
        let path = Path::new("/d/signer");
        let sync = SignError::KeyFile(BlobError::DirSync(std::io::Error::other("fsync")));
        let mut created = Vec::new();
        track_signer_failure(&mut created, path, &sync);
        assert_eq!(created, [PathBuf::from("/d/signer")]);
        let mut created = Vec::new();
        track_signer_failure(&mut created, path, &SignError::PassphraseMismatch);
        assert!(created.is_empty());
    }

    #[test]
    fn an_identity_that_failed_only_its_directory_sync_is_removed() {
        let path = Path::new("/d/id");
        let sync = IdentityError::DirSync(std::io::Error::other("fsync"));
        let mut created = Vec::new();
        track_identity_failure(&mut created, path, &sync);
        assert_eq!(created, [PathBuf::from("/d/id")]);
    }

    #[test]
    fn a_mint_credential_that_failed_only_its_directory_sync_is_removed() {
        let path = Path::new("/d/mint");
        let mut created = Vec::new();
        track_mint_failure(
            &mut created,
            path,
            &BlobError::DirSync(std::io::Error::other("fsync")),
        );
        assert_eq!(created, [PathBuf::from("/d/mint")]);
        let mut created = Vec::new();
        track_mint_failure(&mut created, path, &BlobError::AlreadyExists);
        assert!(created.is_empty());
    }

    #[test]
    fn a_stop_after_the_mint_credential_removes_it_too() {
        let dir = tempfile::tempdir().unwrap();
        let control = Control {
            mint_hook: Some(Arc::new(|c| c.stop.store(true, Ordering::SeqCst))),
            ..Control::default()
        };
        assert_eq!(
            run_init(dir.path(), &control).unwrap_err(),
            "init failed: interrupted; the files it created were removed"
        );
        assert_eq!(left(dir.path()), ["registry.lock"]);
    }

    struct Phrase;
    impl PassphrasePrompt for Phrase {
        fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
            Ok(Zeroizing::new("correct fixture phrase".into()))
        }
    }

    fn run_init(dir: &Path, control: &Control) -> Result<Created, String> {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        init_with(
            &dir.join("id"),
            &dir.join("signer"),
            &dir.join("registry"),
            Some(&dir.join("mint")),
            Box::new(Phrase),
            control,
        )
    }

    fn left(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_failing_identity_step_removes_everything_this_run_created() {
        let dir = tempfile::tempdir().unwrap();
        let control = Control {
            identity_hook: Some(Arc::new(|_| Err(IdentityError::Corrupt))),
            ..Control::default()
        };
        assert_eq!(
            run_init(dir.path(), &control).unwrap_err(),
            "init failed: could not create host identity; the files it created were removed"
        );
        assert_eq!(left(dir.path()), ["registry.lock"]);
    }

    #[test]
    fn a_stop_during_the_final_step_cleans_up_instead_of_succeeding() {
        let dir = tempfile::tempdir().unwrap();
        let control = Control {
            identity_hook: Some(Arc::new(|c| {
                c.stop.store(true, Ordering::SeqCst);
                Ok(())
            })),
            ..Control::default()
        };
        assert_eq!(
            run_init(dir.path(), &control).unwrap_err(),
            "init failed: interrupted; the files it created were removed"
        );
        assert_eq!(left(dir.path()), ["registry.lock"]);
    }

    #[test]
    fn a_foreign_lock_survives_init_and_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("registry.lock"), b"foreign").unwrap();
        let control = Control {
            identity_hook: Some(Arc::new(|_| Err(IdentityError::Corrupt))),
            ..Control::default()
        };
        run_init(dir.path(), &control).unwrap_err();
        assert_eq!(left(dir.path()), ["registry.lock"]);
        assert_eq!(
            fs::read(dir.path().join("registry.lock")).unwrap(),
            b"foreign"
        );
    }

    #[test]
    fn cleanup_lists_what_it_could_not_remove() {
        let dir = tempfile::tempdir().unwrap();
        let (file, stuck) = (dir.path().join("file"), dir.path().join("stuck"));
        fs::write(&file, b"").unwrap();
        fs::create_dir(&stuck).unwrap();
        let control = Control::default();
        control.record(|created| created.extend([file.clone(), stuck.clone()]));
        assert_eq!(
            control.cleanup(),
            format!(
                "could not remove: {} (removed: {})",
                stuck.display(),
                file.display()
            )
        );
        assert_eq!(control.cleanup(), "no files were created");
    }
}
