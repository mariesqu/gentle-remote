use crate::devices::canonical_allowlist;
use crate::store::{
    check_round_trip, encode_file, file_len, open_lock, sync_dir, try_lock, write_atomic,
};
use crate::{Device, DeviceList, HARD_MAX_FILE_LEN, Loaded, MAX_FILE_LEN, WriterError, load};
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
    /// revoked keys from consecutive lists). Exempt from the 4 MiB file cap (up to
    /// `HARD_MAX_FILE_LEN`), so a revocation is always possible.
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

type SyncDir = Box<dyn Fn(&Path) -> std::io::Result<()>>;

/// Appends records to the registry file at `path`, signing through `signer`, which must hold
/// the registry's current key.
pub struct RegistryWriter<'s> {
    path: PathBuf,
    signer: &'s dyn Signer,
    state: Loaded,
    sync: SyncDir,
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
    /// Write the first record (counter 1, signed by its own key) with `devices`.
    ///
    /// Everything that can be checked without the owner runs before the signer is asked for
    /// presence: another writer holding the lock (`Busy`), an existing registry
    /// (`AlreadyExists`), a list that does not round-trip through the decoder, and a file over
    /// the size cap (`TooLarge`).
    ///
    /// The file is installed with a hard link so an existing registry is never replaced: the
    /// file system must support hard links (as for the host-signer key blob); without them
    /// this fails with `Io` and creates nothing.
    ///
    /// `DirSync` means the registry was created and is in place, but the directory fsync
    /// failed; no writer is returned, so call [`RegistryWriter::open`].
    pub fn create(
        path: &Path,
        signer: &'s dyn Signer,
        devices: DeviceList,
    ) -> Result<(Self, Applied), WriterError> {
        Self::create_with(path, signer, devices, Box::new(sync_dir))
    }

    /// `create` with an injectable directory sync, so the `DirSync` outcome is testable.
    pub(crate) fn create_with(
        path: &Path,
        signer: &'s dyn Signer,
        devices: DeviceList,
        sync: SyncDir,
    ) -> Result<(Self, Applied), WriterError> {
        let mut lock = open_lock(path)?;
        let _guard = try_lock(&mut lock)?;
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(WriterError::AlreadyExists);
        }
        let key = VerifyingKey::from_sec1_bytes(&signer.public_key())
            .map_err(|_| WriterError::SignerMismatch)?;
        if DeviceList::decode(&devices.encode())? != devices {
            return Err(WriterError::BadList("device list does not round-trip"));
        }
        if file_len(1, &devices) > MAX_FILE_LEN {
            return Err(WriterError::TooLarge);
        }
        let record = sign_record(signer, 1, [0; 32], devices.digest(), key)?;
        let records = vec![record];
        let head = verify_chain(&records)?;
        let bytes = encode_file(&records, &devices);
        check_round_trip(&bytes, &records, &devices)?;
        write_atomic(path, &bytes, false, &*sync, &|_| Ok(()))?;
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
            sync,
        };
        Ok((writer, applied))
    }

    /// Load and fully verify the registry; refuses on any failure (fail closed).
    pub fn open(path: &Path, signer: &'s dyn Signer) -> Result<Self, WriterError> {
        Ok(Self {
            path: path.to_owned(),
            signer,
            state: load(path)?,
            sync: Box::new(sync_dir),
        })
    }

    /// Replace the directory sync (tests).
    #[cfg(test)]
    pub(crate) fn set_sync(&mut self, sync: SyncDir) {
        self.sync = sync;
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

    /// Append one record for `change`.
    ///
    /// One writer at a time: an exclusive lock on `<registry>.lock` is held for the whole call
    /// (including the signer's presence prompt); if another writer holds it this fails with
    /// `Busy` at once.
    ///
    /// The registry is then re-read and re-verified. The writer has already seen a head (from
    /// `open` or its previous change), and the reloaded chain must extend it: the head it saw
    /// must be in the new chain, at its counter, with the same record digest. Anything else (an
    /// older registry, or a different chain) is `Rollback`, before the signer is called. A
    /// chain that another writer legitimately extended is accepted.
    ///
    /// Every check that does not need the owner runs before the signer is called, including the
    /// size: a change that would take the file over `MAX_FILE_LEN` is `TooLarge` without a
    /// prompt (a revocation may go up to `HARD_MAX_FILE_LEN`). If signing fails, nothing is
    /// written. Immediately before the install the file is re-read once more and its head must
    /// still be the one this change was built on, otherwise `Conflict` and nothing is written.
    ///
    /// `DirSync` means the change landed (the new registry is in place and this writer's state
    /// is updated) but the directory fsync failed.
    pub fn apply(&mut self, change: Change) -> Result<Applied, WriterError> {
        let mut lock = open_lock(&self.path)?;
        let _guard = try_lock(&mut lock)?;
        self.apply_locked(change)
    }

    fn apply_locked(&mut self, change: Change) -> Result<Applied, WriterError> {
        let loaded = load(&self.path)?;
        if !extends(&self.state, &loaded) {
            return Err(WriterError::Rollback);
        }
        self.state = loaded;
        let head = &self.state.head;
        if head.key().to_sec1_point(false).as_bytes() != self.signer.public_key() {
            return Err(WriterError::SignerMismatch);
        }
        let counter = head.counter() + 1;
        let is_revoke = matches!(change, Change::Revoke(_));
        let mut devices = self.state.devices.devices().to_vec();
        let mut key = *head.key();
        match change {
            Change::Pair(d) => devices.push(d),
            Change::Revoke(k) => {
                let at = devices.iter().position(|d| d.device().approval_key == k);
                devices.remove(at.ok_or(WriterError::UnknownDevice)?);
            }
            Change::SetAllowlist { key: k, allowlist } => {
                let list = canonical_allowlist(allowlist)?;
                let at = devices.iter().position(|d| d.device().approval_key == k);
                let at = at.ok_or(WriterError::UnknownDevice)?;
                devices[at] = devices[at].with_allowlist(list)?;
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
        // The size is known before signing (a record is a fixed 233 bytes).
        let limit = if is_revoke {
            HARD_MAX_FILE_LEN
        } else {
            MAX_FILE_LEN
        };
        if file_len(self.state.records.len() + 1, &devices) > limit {
            return Err(WriterError::TooLarge);
        }
        // Signed by the current key (the signer rule), carrying `key`, which differs only
        // for a rotation.
        let record = sign_record(self.signer, counter, *head.digest(), devices.digest(), key)?;
        let mut records = self.state.records.clone();
        records.push(record.clone());
        let new_head = verify_chain(&records)?;
        let bytes = encode_file(&records, &devices);
        check_round_trip(&bytes, &records, &devices)?;

        // Immediately before the install: the file must still be what this change was built on
        // (the owner may have taken a long time to answer the prompt).
        let built_on = *self.state.head.digest();
        let path = self.path.clone();
        let unchanged = move |_: &Path| {
            if load(&path)?.head.digest() == &built_on {
                Ok(())
            } else {
                Err(WriterError::Conflict)
            }
        };
        let dir_sync_failure = match write_atomic(&self.path, &bytes, true, &*self.sync, &unchanged)
        {
            Ok(()) => None,
            Err(WriterError::DirSync(e)) => Some(e),
            Err(e) => return Err(e),
        };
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
        // The change landed (also when only the directory fsync failed).
        self.state = Loaded {
            records,
            head: new_head,
            devices,
        };
        match dir_sync_failure {
            None => Ok(applied),
            Some(e) => Err(WriterError::DirSync(e)),
        }
    }
}

/// Does `new` extend what `seen` showed: the head `seen` ended on is in `new`'s chain at its
/// counter, with the same record digest?
fn extends(seen: &Loaded, new: &Loaded) -> bool {
    let counter = seen.head.counter();
    usize::try_from(counter - 1)
        .ok()
        .and_then(|at| new.records.get(at))
        .is_some_and(|r| r.counter == counter && &r.digest() == seen.head.digest())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gentle_remote_host_signer::SoftwareSigner;
    use gentle_remote_pairing::{ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
    use std::cell::Cell;
    use std::rc::Rc;

    fn phone(label: &str) -> Device {
        let key = SoftwareSigner::generate().public_key();
        Device::new(
            TrustedDevice {
                approval_key: ApprovalKey::from_sec1(&key).unwrap(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new(label).unwrap(),
                attestation_verified: true,
            },
            vec![],
        )
        .unwrap()
    }

    fn failing_sync(calls: Rc<Cell<usize>>) -> SyncDir {
        Box::new(move |_| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::other("injected fsync failure"))
        })
    }

    #[test]
    fn a_directory_sync_failure_on_create_reports_dirsync_with_the_registry_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let signer = SoftwareSigner::generate();
        let calls = Rc::new(Cell::new(0));
        let err = RegistryWriter::create_with(
            &path,
            &signer,
            DeviceList::default(),
            failing_sync(calls.clone()),
        )
        .err()
        .unwrap();
        assert!(matches!(err, WriterError::DirSync(_)), "{err:?}");
        assert_eq!(calls.get(), 1);
        assert_eq!(
            load(&path).unwrap().records.len(),
            1,
            "registry is in place"
        );
        // Reopening works and continues the chain.
        RegistryWriter::open(&path, &signer)
            .unwrap()
            .apply(Change::Pair(phone("a")))
            .unwrap();
    }

    #[test]
    fn a_directory_sync_failure_on_apply_updates_the_state_and_reports_dirsync() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let signer = SoftwareSigner::generate();
        let mut w = RegistryWriter::create(&path, &signer, DeviceList::default())
            .unwrap()
            .0;
        let calls = Rc::new(Cell::new(0));
        w.set_sync(failing_sync(calls.clone()));
        let err = w.apply(Change::Pair(phone("a"))).unwrap_err();
        assert!(matches!(err, WriterError::DirSync(_)), "{err:?}");
        assert_eq!(calls.get(), 1);
        // The change landed: the file and the writer's state both have it.
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.records.len(), 2);
        assert_eq!(loaded.devices.devices().len(), 1);
        assert_eq!(w.head().counter(), 2);
        assert_eq!(w.devices().devices().len(), 1);
        assert_eq!(w.next_counter(), 3);
        // No rollback complaint and no conflict on the next change.
        w.set_sync(Box::new(|_| Ok(())));
        assert_eq!(w.apply(Change::Pair(phone("b"))).unwrap().head.counter(), 3);
    }
}
