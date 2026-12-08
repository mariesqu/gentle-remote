//! `gentle-remote init`: create the three trust files `pair` requires, never replacing any.
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use gentle_remote_host_identity::HostIdentityStore;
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

/// Remove only what this invocation created.
fn cleanup(created: &[PathBuf]) -> String {
    let failed: Vec<_> = created
        .iter()
        .filter(|path| fs::remove_file(path).is_err_and(|e| e.kind() != ErrorKind::NotFound))
        .map(|path| path.display().to_string())
        .collect();
    match (created.is_empty(), failed.is_empty()) {
        (true, _) => "no files were created".into(),
        (_, true) => "the files it created were removed".into(),
        _ => format!("could not remove: {}", failed.join(", ")),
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
    let mut created = Vec::new();
    create_all(
        identity_file,
        signer_file,
        registry_file,
        prompt,
        &mut created,
    )
    .map_err(|reason| format!("init failed: {reason}; {}", cleanup(&created)))
}

fn create_all(
    identity_file: &Path,
    signer_file: &Path,
    registry_file: &Path,
    prompt: Box<dyn PassphrasePrompt + Send>,
    created: &mut Vec<PathBuf>,
) -> Result<Created, &'static str> {
    let prompt = ConfirmedOnce {
        inner: prompt,
        asked: 0,
        first: None,
    };
    let signer = PassphraseSigner::create(signer_file, Box::new(prompt)).map_err(|e| {
        track_signer_failure(created, signer_file, &e);
        match e {
            SignError::PassphraseMismatch => "passphrases did not match",
            SignError::PassphraseTooShort => "passphrase is too short",
            SignError::Cancelled => "passphrase prompt cancelled",
            _ => "could not create registry signer",
        }
    })?;
    created.push(signer_file.to_owned());
    let lock_existed = fs::symlink_metadata(lock_path(registry_file)).is_ok();
    RegistryWriter::create(registry_file, &signer, DeviceList::default()).map_err(|e| {
        if matches!(e, WriterError::DirSync { .. }) {
            track_registry(created, registry_file, lock_existed);
        }
        "could not create approved device registry"
    })?;
    track_registry(created, registry_file, lock_existed);
    let start = StartCheck::run(registry_file, &signer.public_key())
        .map_err(|_| "created registry failed verification")?;
    let keys = HostIdentityStore::new(identity_file)
        .create()
        .map_err(|_| "could not create host identity")?;
    created.push(identity_file.to_owned());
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
}
