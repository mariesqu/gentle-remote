use std::path::{Path, PathBuf};

use gentle_remote_host_signer::{PassphraseSigner, SignError};
use gentle_remote_pairing::{StoreFailed, TrustStore, TrustedDevice};
use gentle_remote_registry_writer::{Change, Device, RegistryWriter, WriterError, load};

type Outcome = Result<(u64, String), &'static str>;

pub(crate) struct Commit<F> {
    registry: PathBuf,
    signer: PassphraseSigner,
    advertised: (u64, [u8; 32]),
    permit: Option<F>,
    pub(crate) outcome: Option<Outcome>,
}

impl<F: FnOnce() -> bool> Commit<F> {
    pub(crate) fn new(
        registry: PathBuf,
        signer: PassphraseSigner,
        advertised: (u64, [u8; 32]),
        permit: F,
    ) -> Self {
        Self {
            registry,
            signer,
            advertised,
            permit: Some(permit),
            outcome: None,
        }
    }

    fn commit(&mut self, device: TrustedDevice) -> Outcome {
        let device = Device::new(device, vec![]).map_err(|_| "invalid pairing device")?;
        let signer = self.signer.unlock().map_err(|error| match error {
            SignError::Cancelled => "passphrase prompt cancelled",
            SignError::PresenceNotGiven => "signer could not authenticate the passphrase",
            _ => "could not unlock registry signer",
        })?;
        let mut writer = RegistryWriter::open(&self.registry, &signer)
            .map_err(|_| "could not open verified registry for pairing")?;
        let permit = self
            .permit
            .take()
            .ok_or("pairing install already attempted")?;
        let applied = writer
            .apply_if_head_equals(Change::Pair(device), self.advertised, permit)
            .map_err(commit_message)?;
        verify_reload(&self.registry, applied.head.digest())
    }
}

impl<F: FnOnce() -> bool> TrustStore for Commit<F> {
    fn persist(&mut self, device: TrustedDevice) -> Result<(), StoreFailed> {
        let result = self.commit(device);
        let status = result.as_ref().map(|_| ()).map_err(|_| StoreFailed);
        self.outcome = Some(result);
        status
    }
}

fn commit_message(error: WriterError) -> &'static str {
    match error {
        WriterError::Conflict => "registry changed since the phone was shown it; re-run pair",
        WriterError::DirSync { .. } => {
            "pairing possibly committed (directory sync failed); check the registry before re-running pair"
        }
        _ => "could not commit pairing registry change",
    }
}

fn verify_reload(registry: &Path, applied_digest: &[u8; 32]) -> Outcome {
    let loaded = load(registry).map_err(
        |_| "pairing committed but reload failed; check the registry before re-running pair",
    )?;
    if loaded.head.digest() != applied_digest {
        return Err(
            "pairing committed but head changed; check the registry before re-running pair",
        );
    }
    Ok((loaded.head.counter(), hex::encode(loaded.head.digest())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gentle_remote_host_signer::SoftwareSigner;
    use gentle_remote_registry_writer::{Applied, DeviceList};

    fn genesis(path: &Path) -> Applied {
        let signer = SoftwareSigner::generate();
        RegistryWriter::create(path, &signer, DeviceList::default())
            .unwrap()
            .1
    }

    #[test]
    fn writer_failures_map_to_the_runbook_messages() {
        let dir = tempfile::tempdir().unwrap();
        let applied = Box::new(genesis(&dir.path().join("registry")));
        let sync = WriterError::DirSync {
            source: std::io::Error::other("injected fsync failure"),
            applied,
        };
        assert_eq!(
            commit_message(sync),
            "pairing possibly committed (directory sync failed); check the registry before re-running pair"
        );
        assert_eq!(
            commit_message(WriterError::Conflict),
            "registry changed since the phone was shown it; re-run pair"
        );
        assert_eq!(
            commit_message(WriterError::TooLarge),
            "could not commit pairing registry change"
        );
    }

    #[test]
    fn reload_outcomes_report_failure_mismatch_and_success() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        assert_eq!(
            verify_reload(&path, &[0; 32]),
            Err("pairing committed but reload failed; check the registry before re-running pair")
        );
        let applied = genesis(&path);
        assert_eq!(
            verify_reload(&path, &[0; 32]),
            Err("pairing committed but head changed; check the registry before re-running pair")
        );
        let digest = applied.head.digest();
        assert_eq!(verify_reload(&path, digest), Ok((1, hex::encode(digest))));
    }
}
