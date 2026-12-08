//! `gentle-remote init`: create the three trust files `pair` requires, never replacing any.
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

/// What the owner needs next: the relay host ID for the token, and the genesis head.
#[derive(Debug)]
pub struct Created {
    pub relay_host_id: String,
    pub counter: u64,
    pub digest_prefix: String,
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
fn check_parent(path: &Path) -> Result<(), &'static str> {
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
fn check_parent(_: &Path) -> Result<(), &'static str> {
    Err("init requires Unix directory permissions")
}

/// Shared between the blocking worker and its parent: the stop request and the paths this
/// run created, so the parent can still clean up after a worker panic.
#[derive(Clone, Default)]
pub struct Control {
    pub stop: Arc<AtomicBool>,
    pub created: Arc<Mutex<Vec<PathBuf>>>,
}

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

fn lock_path(registry: &Path) -> PathBuf {
    let mut lock = registry.as_os_str().to_owned();
    lock.push(".lock");
    lock.into()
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

/// After a failed registry create: a DirSync failure left the registry in place; any other
/// failure leaves behind only a lock file this run made, or a registry that appeared.
fn track_registry_failure(
    created: &mut Vec<PathBuf>,
    registry: &Path,
    lock_existed: bool,
    error: &WriterError,
) {
    if matches!(error, WriterError::DirSync { .. }) {
        return track_registry(created, registry, lock_existed);
    }
    if !lock_existed && fs::symlink_metadata(lock_path(registry)).is_ok() {
        created.push(lock_path(registry));
    }
    // Never remove a registry that another process created first.
    if !matches!(error, WriterError::AlreadyExists) && fs::symlink_metadata(registry).is_ok() {
        created.push(registry.to_owned());
    }
}

/// The registry file is ours; its lock file only if this run created it.
fn track_registry(created: &mut Vec<PathBuf>, registry: &Path, lock_existed: bool) {
    created.push(registry.to_owned());
    if !lock_existed {
        created.push(lock_path(registry));
    }
}

pub fn init(
    identity_file: &Path,
    signer_file: &Path,
    registry_file: &Path,
    prompt: Box<dyn PassphrasePrompt + Send>,
) -> Result<Created, String> {
    init_with(
        identity_file,
        signer_file,
        registry_file,
        prompt,
        &Control::default(),
    )
}

/// `init` with a stop flag checked at each step boundary and a shared list of created paths.
pub fn init_with(
    identity_file: &Path,
    signer_file: &Path,
    registry_file: &Path,
    prompt: Box<dyn PassphrasePrompt + Send>,
    control: &Control,
) -> Result<Created, String> {
    for path in [identity_file, signer_file, registry_file] {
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
    create_all(identity_file, signer_file, registry_file, prompt, control)
        .map_err(|reason| format!("init failed: {reason}; {}", control.cleanup()))
}

fn create_all(
    identity_file: &Path,
    signer_file: &Path,
    registry_file: &Path,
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
    let lock_existed = fs::symlink_metadata(lock_path(registry_file)).is_ok();
    RegistryWriter::create(registry_file, &signer, DeviceList::default()).map_err(|e| {
        control.record(|created| track_registry_failure(created, registry_file, lock_existed, &e));
        "could not create approved device registry"
    })?;
    control.record(|created| track_registry(created, registry_file, lock_existed));
    let start = StartCheck::run(registry_file, &signer.public_key())
        .map_err(|_| "created registry failed verification")?;
    if control.stopped() {
        return Err(STOPPED);
    }
    let keys = HostIdentityStore::new(identity_file)
        .create()
        .map_err(|e| {
            control.record(|created| track_identity_failure(created, identity_file, &e));
            "could not create host identity"
        })?;
    control.record(|created| created.push(identity_file.to_owned()));
    Ok(Created {
        relay_host_id: HostIdentity::from_keys(keys).relay_host_id().to_owned(),
        counter: start.head.counter(),
        digest_prefix: hex::encode(start.head.digest())[..12].to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_preexisting_lock_file_is_never_scheduled_for_removal() {
        let registry = Path::new("/d/registry");
        let mut created = Vec::new();
        track_registry(&mut created, registry, true);
        assert_eq!(created, [PathBuf::from("/d/registry")]);
        let mut created = Vec::new();
        track_registry(&mut created, registry, false);
        assert_eq!(
            created,
            [
                PathBuf::from("/d/registry"),
                PathBuf::from("/d/registry.lock")
            ]
        );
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
    fn a_failed_registry_create_removes_the_lock_this_run_made() {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("registry");
        fs::write(lock_path(&registry), b"").unwrap();
        let mut created = Vec::new();
        track_registry_failure(&mut created, &registry, false, &WriterError::TooLarge);
        assert_eq!(created, [lock_path(&registry)]);
        // A lock that already existed is not ours; a registry that appeared is.
        fs::write(&registry, b"").unwrap();
        let mut created = Vec::new();
        track_registry_failure(&mut created, &registry, true, &WriterError::TooLarge);
        assert_eq!(created, std::slice::from_ref(&registry));
        let mut created = Vec::new();
        track_registry_failure(&mut created, &registry, true, &WriterError::AlreadyExists);
        assert!(created.is_empty());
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
