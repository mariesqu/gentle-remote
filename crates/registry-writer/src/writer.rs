use crate::devices::canonical_allowlist;
use crate::store::{encode_file, write_atomic};
use crate::{Device, DeviceList, Loaded, WriterError, load};
use gentle_remote_host_signer::{Signer, verify_rotation_pop};
use gentle_remote_pairing::ApprovalKey;
use gentle_remote_registry::{Record, VerifiedHead, signed_prefix, verify_chain};
use p256::ecdsa::VerifyingKey;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// One change; each appends exactly one record.
pub enum Change {
    /// Add a device (a key already paired is refused).
    Pair(Device),
    /// Remove a device from the list; a revoked device is simply absent (T21 derives the
    /// revoked keys from consecutive lists).
    Revoke(ApprovalKey),
    /// Replace one device's allowlist.
    SetAllowlist {
        key: ApprovalKey,
        allowlist: Vec<String>,
    },
    /// Rotate the registry key. `proof` is the new key's proof of possession for
    /// [`RegistryWriter::next_counter`], made with `prove_rotation` by the new signer. It is
    /// checked here and is not stored in the record.
    Rotate {
        new_key: [u8; 65],
        proof: Option<[u8; 64]>,
    },
}

/// The result of a successful change, for the terminal to print.
#[derive(Debug, Clone)]
pub struct Applied {
    /// The new verified head.
    pub head: VerifiedHead,
    /// The appended record.
    pub record: Record,
    /// Fingerprint of the registry key current at the new head (the new key after a rotation).
    pub fingerprint: String,
}

/// The registry key fingerprint: SHA-256 of the 65-byte key as 64 lowercase hex characters in
/// 16 groups of four, the same form as `gentle_remote_pairing::Fingerprint`.
pub fn fingerprint(key: &[u8; 65]) -> String {
    let digest = Sha256::digest(key);
    let groups: Vec<String> = digest
        .chunks(2)
        .map(|p| format!("{:02x}{:02x}", p[0], p[1]))
        .collect();
    groups.join(" ")
}

/// Appends records to the registry file at `path`, signing through `signer`, which must hold
/// the registry's current key.
pub struct RegistryWriter<'s> {
    path: PathBuf,
    signer: &'s dyn Signer,
    state: Loaded,
}

fn sign_record(
    signer: &dyn Signer,
    counter: u64,
    prev: [u8; 32],
    devices: [u8; 32],
    key: VerifyingKey,
) -> Result<Record, WriterError> {
    let signature = signer.sign(&signed_prefix(counter, &prev, &devices, &key))?;
    Ok(Record {
        counter,
        prev,
        devices,
        key,
        signature,
    })
}

impl<'s> RegistryWriter<'s> {
    /// Write the first record (counter 1, signed by its own key) with `devices`. Refuses to
    /// replace an existing registry, before the signer is asked for presence.
    pub fn create(
        path: &Path,
        signer: &'s dyn Signer,
        devices: DeviceList,
    ) -> Result<(Self, Applied), WriterError> {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(WriterError::AlreadyExists);
        }
        let key = VerifyingKey::from_sec1_bytes(&signer.public_key())
            .map_err(|_| WriterError::SignerMismatch)?;
        let record = sign_record(signer, 1, [0; 32], devices.digest(), key)?;
        let records = vec![record];
        let head = verify_chain(&records)?;
        write_atomic(path, &encode_file(&records, &devices), false, &|_| Ok(()))?;
        let applied = Applied {
            fingerprint: fingerprint(&signer.public_key()),
            record: records[0].clone(),
            head: head.clone(),
        };
        let state = Loaded {
            records,
            head,
            devices,
        };
        let writer = Self {
            path: path.to_owned(),
            signer,
            state,
        };
        Ok((writer, applied))
    }

    /// Load and fully verify the registry; refuses on any failure (fail closed).
    pub fn open(path: &Path, signer: &'s dyn Signer) -> Result<Self, WriterError> {
        Ok(Self {
            path: path.to_owned(),
            signer,
            state: load(path)?,
        })
    }

    /// The verified head as of the last load or change.
    pub fn head(&self) -> &VerifiedHead {
        &self.state.head
    }

    pub fn devices(&self) -> &DeviceList {
        &self.state.devices
    }

    /// The counter the next record will carry: what a rotation proof must name.
    pub fn next_counter(&self) -> u64 {
        self.state.head.counter() + 1
    }

    /// Append one record for `change`. The registry is re-read and re-verified first, so a file
    /// edited since it was opened is refused. Every check that does not need the owner runs
    /// before the signer is called; if signing fails, nothing is written.
    pub fn apply(&mut self, change: Change) -> Result<Applied, WriterError> {
        self.state = load(&self.path)?;
        let head = &self.state.head;
        if head.key().to_sec1_point(false).as_bytes() != self.signer.public_key() {
            return Err(WriterError::SignerMismatch);
        }
        let counter = head.counter() + 1;
        let mut devices = self.state.devices.devices().to_vec();
        let mut key = *head.key();
        match change {
            Change::Pair(d) => {
                devices.push(Device::new(d.device, d.allowlist)?);
            }
            Change::Revoke(k) => {
                let at = devices.iter().position(|d| d.device.approval_key == k);
                devices.remove(at.ok_or(WriterError::UnknownDevice)?);
            }
            Change::SetAllowlist { key: k, allowlist } => {
                let list = canonical_allowlist(allowlist)?;
                let d = devices
                    .iter_mut()
                    .find(|d| d.device.approval_key == k)
                    .ok_or(WriterError::UnknownDevice)?;
                d.allowlist = list;
            }
            Change::Rotate { new_key, proof } => {
                let proof = proof.ok_or(WriterError::MissingRotationProof)?;
                let old = self.signer.public_key();
                if new_key == old {
                    return Err(WriterError::RotationToSameKey);
                }
                verify_rotation_pop(&old, &new_key, counter, &proof)?;
                key = VerifyingKey::from_sec1_bytes(&new_key)
                    .map_err(|_| gentle_remote_host_signer::RotationError::BadKey)?;
            }
        }
        let devices = DeviceList::new(devices)?;
        // Signed by the current key (the signer rule), carrying `key`, which differs only
        // for a rotation.
        let record = sign_record(self.signer, counter, *head.digest(), devices.digest(), key)?;
        let mut records = self.state.records.clone();
        records.push(record.clone());
        let new_head = verify_chain(&records)?;
        write_atomic(&self.path, &encode_file(&records, &devices), true, &|_| {
            Ok(())
        })?;
        let applied = Applied {
            fingerprint: fingerprint(
                &new_head
                    .key()
                    .to_sec1_point(false)
                    .as_bytes()
                    .try_into()
                    .expect("65 bytes"),
            ),
            record,
            head: new_head.clone(),
        };
        self.state = Loaded {
            records,
            head: new_head,
            devices,
        };
        Ok(applied)
    }
}
