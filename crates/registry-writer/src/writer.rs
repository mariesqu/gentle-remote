use crate::devices::canonical_allowlist;
use crate::store::{
    Format, Installed, check_round_trip, encode_file, file_len, load_with_bytes, open_lock,
    read_registry, sync_dir, try_lock, write_atomic,
};
use crate::{Device, DeviceList, HARD_MAX_FILE_LEN, Loaded, MAX_FILE_LEN, WriterError};
use gentle_remote_host_signer::{Signer, verify_rotation_pop};
use gentle_remote_pairing::ApprovalKey;
use gentle_remote_registry::{Record, SigningDomain, VerifiedHead};
use p256::ecdsa::VerifyingKey;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// One change; each appends exactly one record.
pub enum Change {
    /// Add a device (a key already paired is refused).
    Pair(Device),
    /// Remove a device from the list; a revoked device is simply absent (T21 derives the
    /// revoked keys from consecutive lists). Exempt from the 4 MiB file cap, up to
    /// `HARD_MAX_FILE_LEN` (8 MiB): at least ~18,000 revocations remain possible past the cap,
    /// then `TooLarge`. Bounded, not unlimited; chain compaction is the real fix.
    ///
    /// A revocation whose result exceeds that ceiling is refused with `TooLarge`.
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
    limits: Limits,
    format: Format,
}

/// The file size limits: `cap` for pair, allowlist and rotate; `hard` for a revocation.
#[derive(Clone, Copy)]
struct Limits {
    cap: u64,
    hard: u64,
}

const LIMITS: Limits = Limits {
    cap: MAX_FILE_LEN,
    hard: HARD_MAX_FILE_LEN,
};

fn sign_record(
    domain: SigningDomain,
    signer: &dyn Signer,
    counter: u64,
    prev: [u8; 32],
    devices: [u8; 32],
    key: VerifyingKey,
) -> Result<Record, WriterError> {
    let mut record = Record {
        counter,
        prev,
        devices,
        key,
        signature: [0; 64],
    };
    record.signature = signer.sign(&domain.signed_bytes(&record))?;
    Ok(record)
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
    /// Creation also needs advisory file locks on `<registry>.lock`; where the lock call
    /// fails for any reason but contention this is `LockUnsupported`, and a non-regular
    /// file at the lock path is `LockPath`.
    ///
    /// `DirSync` means the registry was created and is in place, but the directory fsync
    /// failed; no writer is returned, so call [`RegistryWriter::open`]. The error carries the
    /// [`Applied`] result (its fingerprint) of the creation.
    pub fn create(
        path: &Path,
        signer: &'s dyn Signer,
        devices: DeviceList,
    ) -> Result<(Self, Applied), WriterError> {
        Self::create_with(
            path,
            signer,
            devices,
            Box::new(sync_dir),
            Format::Production,
        )
    }

    /// Create a synthetic registry that production loaders will not accept.
    #[cfg(feature = "test-support")]
    pub fn create_fixture(
        path: &Path,
        signer: &'s dyn Signer,
    ) -> Result<(Self, Applied), WriterError> {
        Self::create_with(
            path,
            signer,
            DeviceList::default(),
            Box::new(sync_dir),
            Format::Fixture,
        )
    }

    /// `create` with an injectable directory sync, so the `DirSync` outcome is testable.
    pub(crate) fn create_with(
        path: &Path,
        signer: &'s dyn Signer,
        devices: DeviceList,
        sync: SyncDir,
        format: Format,
    ) -> Result<(Self, Applied), WriterError> {
        format.check(&devices)?;
        let mut lock = open_lock(path)?;
        let _guard = try_lock(&mut lock)?;
        // Only a definite "not found" counts as absent; any other error is not an answer.
        // The error arm is a defensive guard: the lock file sits in the same directory and
        // was opened above, so a directory error (ENOTDIR, EACCES) stops `open_lock` first and
        // no public input reaches it (see the ENOTDIR test in tests/hardening.rs).
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Err(WriterError::AlreadyExists),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let key = VerifyingKey::from_sec1_bytes(&signer.public_key())
            .map_err(|_| WriterError::SignerMismatch)?;
        if DeviceList::decode_structural(&devices.encode())? != devices {
            return Err(WriterError::BadList("device list does not round-trip"));
        }
        if file_len(1, &devices) > MAX_FILE_LEN {
            return Err(WriterError::TooLarge);
        }
        let domain = format.domain();
        let record = sign_record(domain, signer, 1, [0; 32], devices.digest(), key)?;
        let records = vec![record];
        let head = domain.verify(None, &records)?;
        let bytes = encode_file(format, &records, &devices);
        check_round_trip(format, &bytes, &records, &devices)?;
        let dir_sync = write_atomic(path, &bytes, false, &*sync, &|_| Ok(()))?;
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
            limits: LIMITS,
            format,
        };
        match dir_sync {
            Installed::Durable => Ok((writer, applied)),
            Installed::NotDurable(source) => Err(WriterError::DirSync {
                source,
                applied: Box::new(applied),
            }),
        }
    }

    /// Load and fully verify the registry; refuses on any failure (fail closed).
    pub fn open(path: &Path, signer: &'s dyn Signer) -> Result<Self, WriterError> {
        Self::open_with(path, signer, Format::Production)
    }

    #[cfg(feature = "test-support")]
    pub fn open_fixture(path: &Path, signer: &'s dyn Signer) -> Result<Self, WriterError> {
        Self::open_with(path, signer, Format::Fixture)
    }

    fn open_with(path: &Path, signer: &'s dyn Signer, format: Format) -> Result<Self, WriterError> {
        Ok(Self {
            path: path.to_owned(),
            signer,
            state: load_with_bytes(path, format)?.1,
            sync: Box::new(sync_dir),
            limits: LIMITS,
            format,
        })
    }

    /// Replace the size limits (tests): the real ceilings are too big to build quickly.
    #[cfg(test)]
    pub(crate) fn set_limits(&mut self, cap: u64, hard: u64) {
        self.limits = Limits { cap, hard };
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
    /// Taking the lock needs advisory-lock support from the file system, like `create` needs
    /// hard links: a lock failure other than contention is `LockUnsupported`, and anything but
    /// a regular file at the lock path is `LockPath`.
    ///
    /// The registry is then re-read and re-verified. The writer has already seen a head (from
    /// `open` or its previous change), and the reloaded chain must extend it: the head it saw
    /// must be in the new chain, at its counter, with the same record digest. Anything else (an
    /// older registry, or a different chain) is `Rollback`, before the signer is called. A
    /// chain that another writer legitimately extended is accepted.
    ///
    /// Every check that does not need the owner runs before the signer is called, including the
    /// size: a change that would take the file over `MAX_FILE_LEN` is `TooLarge` without a
    /// prompt (a revocation may go up to `HARD_MAX_FILE_LEN`, a bounded headroom). If signing
    /// fails, nothing is written.
    ///
    /// Signatures are verified once per call over the stored chain (the load) and once for the
    /// new record. Immediately before the install the file is re-read and must be byte for byte
    /// the file this change was built on (those bytes were fully verified at the load, so equal
    /// bytes mean the same verified chain and list, which is at least as strong as comparing
    /// head digests, and needs no second verification); a file that is different, missing, not
    /// regular or corrupt is `Conflict`, and nothing is written. A genuine I/O error on that
    /// re-read (permission denied, EIO) is `Io`, and a file over the read limit is `TooLarge`;
    /// neither is masked as `Conflict`, and nothing is written.
    ///
    /// `DirSync` means the change landed (the new registry is in place and this writer's state
    /// is updated) but the directory fsync failed; the error carries the [`Applied`] result.
    pub fn apply(&mut self, change: Change) -> Result<Applied, WriterError> {
        self.apply_if(change, || true)
    }

    /// Like `apply`, but authorize staging the signed candidate before any temporary
    /// registry is written. The writer still checks for conflicts just before install.
    pub fn apply_if(
        &mut self,
        change: Change,
        authorize_install: impl FnOnce() -> bool,
    ) -> Result<Applied, WriterError> {
        self.apply_locked(change, None, authorize_install)
    }

    /// Like `apply_if`, but require the locked reload to match the advertised head.
    pub fn apply_if_head_equals(
        &mut self,
        change: Change,
        expected: (u64, [u8; 32]),
        authorize_install: impl FnOnce() -> bool,
    ) -> Result<Applied, WriterError> {
        self.apply_locked(change, Some(expected), authorize_install)
    }

    fn apply_locked(
        &mut self,
        change: Change,
        expected: Option<(u64, [u8; 32])>,
        authorize_install: impl FnOnce() -> bool,
    ) -> Result<Applied, WriterError> {
        let mut lock = open_lock(&self.path)?;
        let _guard = try_lock(&mut lock)?;
        let (built_on, loaded) = load_with_bytes(&self.path, self.format)?;
        if expected.is_some_and(|head| head != (loaded.head.counter(), *loaded.head.digest())) {
            return Err(WriterError::Conflict);
        }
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
            Change::Pair(d) => {
                if matches!(self.format, Format::Production) && !d.device().attestation_verified {
                    return Err(WriterError::BadList("device attestation is unverified"));
                }
                devices.push(d);
            }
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
        let devices = DeviceList::new_structural(devices)?;
        self.format.check(&devices)?;
        // The size is known before signing (a record is a fixed 233 bytes).
        let limit = if is_revoke {
            self.limits.hard
        } else {
            self.limits.cap
        };
        if file_len(self.state.records.len() + 1, &devices) > limit {
            return Err(WriterError::TooLarge);
        }
        // Signed by the current key (the signer rule), carrying `key`, which differs only
        // for a rotation.
        let domain = self.format.domain();
        let prev = *head.digest();
        let record = sign_record(domain, self.signer, counter, prev, devices.digest(), key)?;
        // The stored chain was verified by the load; only the new record is checked here.
        let new_head = domain.verify(Some(head), std::slice::from_ref(&record))?;
        let mut records = self.state.records.clone();
        records.push(record.clone());
        let bytes = encode_file(self.format, &records, &devices);
        check_round_trip(self.format, &bytes, &records, &devices)?;

        // Immediately before the install: the file must still be the bytes this change was built
        // on (the owner may have taken a long time to answer the prompt). A different, deleted,
        // swapped, non-regular or corrupt file is a conflict; a genuine I/O error (permission
        // denied, EIO) or a file over the read limit is reported as itself, not as a conflict.
        let path = self.path.clone();
        let unchanged = move |_: &Path| match read_registry(&path) {
            Ok(now) if now == built_on => Ok(()),
            Ok(_) => Err(WriterError::Conflict),
            // Deleted between the metadata check and the open.
            Err(WriterError::Io(io)) if io.kind() == std::io::ErrorKind::NotFound => {
                Err(WriterError::Conflict)
            }
            Err(e @ (WriterError::Io(_) | WriterError::TooLarge)) => Err(e),
            Err(_) => Err(WriterError::Conflict),
        };
        if !authorize_install() {
            return Err(WriterError::InstallCancelled);
        }
        let dir_sync_failure = write_atomic(&self.path, &bytes, true, &*self.sync, &unchanged)?;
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
            Installed::Durable => Ok(applied),
            Installed::NotDurable(source) => Err(WriterError::DirSync {
                source,
                applied: Box::new(applied),
            }),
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
    use crate::load;
    use gentle_remote_host_signer::{SignError, SoftwareSigner};
    use gentle_remote_pairing::{ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
    use gentle_remote_registry::RECORD_LEN;
    use std::cell::Cell;
    use std::rc::Rc;

    fn phone(label: &str) -> Device {
        let key = SoftwareSigner::generate().public_key();
        Device::new(
            TrustedDevice {
                device_key: crate::registry_keys::device_key(&key),
                approval_key: ApprovalKey::from_sec1(&key).unwrap(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new(label).unwrap(),
                attestation_verified: true,
            },
            vec![],
        )
        .unwrap()
    }

    /// A software signer that counts how often it is asked to sign.
    struct Counting {
        inner: SoftwareSigner,
        calls: Cell<usize>,
    }

    impl Counting {
        fn new() -> Self {
            Self {
                inner: SoftwareSigner::generate(),
                calls: Cell::new(0),
            }
        }
    }

    impl Signer for Counting {
        fn public_key(&self) -> [u8; 65] {
            self.inner.public_key()
        }
        fn sign(&self, msg: &[u8]) -> Result<[u8; 64], SignError> {
            self.calls.set(self.calls.get() + 1);
            self.inner.sign(msg)
        }
    }

    #[test]
    fn advertised_head_refuses_a_concurrent_append_before_signing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        let signer = Counting::new();
        let (mut pairing, initial) =
            RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
        let expected = (initial.head.counter(), *initial.head.digest());
        let mut other = RegistryWriter::open(&path, &signer).unwrap();
        other.apply(Change::Pair(phone("other"))).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let result = pairing.apply_if_head_equals(Change::Pair(phone("p")), expected, || true);
        assert!(matches!(result, Err(WriterError::Conflict)));
        assert_eq!(signer.calls.get(), 2);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(load(&path).unwrap().head.counter(), expected.0 + 1);
    }

    #[test]
    fn matching_head_still_requires_install_permission() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        let signer = Counting::new();
        let (mut writer, initial) =
            RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let expected = (initial.head.counter(), *initial.head.digest());
        let called = Cell::new(false);
        let result = writer.apply_if_head_equals(Change::Pair(phone("p")), expected, || {
            called.set(true);
            false
        });
        assert!(called.get());
        assert!(matches!(result, Err(WriterError::InstallCancelled)));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(load(&path).unwrap().head, initial.head);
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
            Format::Production,
        )
        .err()
        .unwrap();
        let WriterError::DirSync { applied, .. } = err else {
            panic!("{err:?}");
        };
        assert_eq!(calls.get(), 1);
        // The result of the change that landed is not lost.
        assert_eq!(applied.fingerprint, fingerprint(&signer.public_key()));
        assert_eq!(applied.head.counter(), 1);
        assert_eq!(applied.head, load(&path).unwrap().head);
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
        let WriterError::DirSync { applied, .. } = err else {
            panic!("{err:?}");
        };
        assert_eq!(calls.get(), 1);
        assert_eq!(applied.fingerprint, fingerprint(&signer.public_key()));
        assert_eq!(applied.head.counter(), 2);
        assert_eq!(applied.head, *w.head());
        assert_eq!(applied.record.counter, 2);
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

    #[test]
    fn dirsync_after_a_rotation_carries_the_new_key_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let old = SoftwareSigner::generate();
        let new = SoftwareSigner::generate();
        let mut w = RegistryWriter::create(&path, &old, DeviceList::default())
            .unwrap()
            .0;
        w.set_sync(failing_sync(Rc::default()));
        let proof =
            gentle_remote_host_signer::prove_rotation(&new, &old.public_key(), w.next_counter())
                .unwrap();
        let err = w
            .apply(Change::Rotate {
                new_key: new.public_key(),
                proof: Some(proof),
            })
            .unwrap_err();
        let WriterError::DirSync { applied, .. } = err else {
            panic!("{err:?}");
        };
        assert_eq!(applied.fingerprint, fingerprint(&new.public_key()));
    }

    /// A writer with one device, its file length, and the length a revocation of that device
    /// would produce (one more record, an empty list).
    fn one_device<'a>(path: &Path, signer: &'a Counting) -> (RegistryWriter<'a>, Device, u64, u64) {
        let d = phone("a");
        let list = DeviceList::new(vec![d.clone()]).unwrap();
        let w = RegistryWriter::create(path, signer, list.clone())
            .unwrap()
            .0;
        let now = file_len(1, &list);
        assert_eq!(std::fs::metadata(path).unwrap().len(), now);
        (w, d, now, file_len(2, &DeviceList::default()))
    }

    #[test]
    fn the_default_revoke_ceiling_is_twice_the_cap() {
        assert_eq!(HARD_MAX_FILE_LEN, 2 * MAX_FILE_LEN);
    }

    #[test]
    fn a_revoke_that_would_pass_the_hard_ceiling_is_refused_before_signing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let signer = Counting::new();
        let (mut w, d, now, after) = one_device(&path, &signer);
        let signed_at_creation = signer.calls.get();
        assert_eq!(signed_at_creation, 1);
        let before = std::fs::read(&path).unwrap();
        // One byte under what the revocation needs: the ceiling is what a revoke is held to.
        w.set_limits(0, after - 1);
        let err = w
            .apply(Change::Revoke(d.device().approval_key.clone()))
            .unwrap_err();
        assert!(matches!(err, WriterError::TooLarge), "{err:?}");
        assert_eq!(signer.calls.get(), signed_at_creation, "signer was called");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(w.head().counter(), 1);
        // Exactly at the ceiling it is accepted, although far over the (here zero) cap.
        w.set_limits(0, after);
        let applied = w
            .apply(Change::Revoke(d.device().approval_key.clone()))
            .unwrap();
        assert_eq!(signer.calls.get(), signed_at_creation + 1);
        assert_eq!(applied.head.counter(), 2);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), after);
        assert!(after > 0 && now > 0);
    }

    #[test]
    fn a_rotation_is_refused_at_the_cap_before_signing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.bin");
        let signer = Counting::new();
        let new = SoftwareSigner::generate();
        let (mut w, _d, now, _) = one_device(&path, &signer);
        let signed_at_creation = signer.calls.get();
        let next = file_len(2, w.devices());
        let before = std::fs::read(&path).unwrap();
        let proof =
            gentle_remote_host_signer::prove_rotation(&new, &signer.public_key(), w.next_counter())
                .unwrap();
        let rotate = || Change::Rotate {
            new_key: new.public_key(),
            proof: Some(proof),
        };
        assert_eq!(next, now + RECORD_LEN as u64);
        // The hard ceiling does not help a rotation: only the cap applies.
        w.set_limits(next - 1, u64::MAX);
        let err = w.apply(rotate()).unwrap_err();
        assert!(matches!(err, WriterError::TooLarge), "{err:?}");
        assert_eq!(signer.calls.get(), signed_at_creation, "signer was called");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        w.set_limits(next, u64::MAX);
        assert_eq!(w.apply(rotate()).unwrap().head.counter(), 2);
        assert_eq!(signer.calls.get(), signed_at_creation + 1);
    }
}
