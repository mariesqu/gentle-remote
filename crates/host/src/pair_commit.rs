use std::path::PathBuf;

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
        let applied = writer.apply_if_head_equals(Change::Pair(device), self.advertised, permit).map_err(|error| match error {
            WriterError::Conflict => "registry changed since the phone was shown it; re-run pair",
            WriterError::DirSync { .. } => "pairing possibly committed (directory sync failed); check the registry before re-running pair",
            _ => "could not commit pairing registry change",
        })?;
        let loaded = load(&self.registry).map_err(
            |_| "pairing committed but reload failed; check the registry before re-running pair",
        )?;
        if loaded.head.digest() != applied.head.digest() {
            return Err(
                "pairing committed but head changed; check the registry before re-running pair",
            );
        }
        Ok((loaded.head.counter(), hex::encode(loaded.head.digest())))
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
