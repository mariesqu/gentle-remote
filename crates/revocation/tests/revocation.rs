use gentle_remote_e2ee::{DEVICE_SPKI_LEN, DeviceKey};
use p256::ecdsa::SigningKey;

#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;
use gentle_remote_host_signer::{Signer as _, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry_writer::{
    Change, Device, DeviceList, RegistryWriter, WriterError, load,
};
use gentle_remote_revocation::{
    Denied, DeviceRef, MemorySessions, RevocationGate, SessionRegistry,
};
use std::path::{Path, PathBuf};

const TRANSCRIPT: [u8; 32] = [42; 32];

struct Phone {
    seed: SigningKey,
    public: DeviceKey,
    approval: ApprovalKey,
}

impl Phone {
    fn new(seed: u8) -> Self {
        let seed = connection_keys::signing_key(seed);
        Self {
            public: connection_keys::public_key(&seed),
            seed,
            approval: ApprovalKey::from_sec1(&SoftwareSigner::generate().public_key()).unwrap(),
        }
    }

    fn pair(&self, writer: &mut RegistryWriter<'_>) {
        let device = Device::new(
            TrustedDevice {
                device_key: self.public,
                approval_key: self.approval.clone(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new("phone").unwrap(),
                attestation_verified: true,
            },
            vec![],
        )
        .unwrap();
        writer.apply(Change::Pair(device)).unwrap();
    }

    fn authorize(&self, gate: &RevocationGate) -> Result<DeviceRef, Denied> {
        gate.authorize(
            &TRANSCRIPT,
            self.public.as_bytes(),
            &connection_keys::proof(&self.seed, &TRANSCRIPT),
        )
    }
}

fn fixture() -> (tempfile::TempDir, PathBuf, SoftwareSigner) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    (dir, path, SoftwareSigner::generate())
}

fn create<'a>(path: &Path, signer: &'a SoftwareSigner) -> RegistryWriter<'a> {
    RegistryWriter::create(path, signer, DeviceList::default())
        .unwrap()
        .0
}

#[test]
fn only_a_paired_device_with_the_current_transcript_proof_authorizes() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let phone = Phone::new(1);
    assert_eq!(phone.authorize(&RevocationGate::default()), Err(Denied));
    assert_eq!(
        phone.authorize(&RevocationGate::open(&path).unwrap()),
        Err(Denied)
    );
    phone.pair(&mut writer);
    let gate = RevocationGate::open(&path).unwrap();

    let identity = phone.authorize(&gate).unwrap();
    assert!(identity.device_key() == phone.public);
    assert!(identity.approval_key() == &phone.approval);
    let wrong_transcript = connection_keys::proof(&phone.seed, &[43; 32]);
    assert_eq!(
        gate.authorize(&TRANSCRIPT, phone.public.as_bytes(), &wrong_transcript),
        Err(Denied)
    );
    assert_eq!(Phone::new(2).authorize(&gate), Err(Denied));
}

#[test]
fn revocation_closes_only_the_removed_devices_sessions_and_repair_needs_a_pair_record() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let (a, b) = (Phone::new(1), Phone::new(2));
    a.pair(&mut writer);
    b.pair(&mut writer);
    let mut gate = RevocationGate::open(&path).unwrap();
    let (a_ref, b_ref) = (a.authorize(&gate).unwrap(), b.authorize(&gate).unwrap());
    let mut sessions = MemorySessions::default();
    sessions.register(a_ref.device_key(), 1);
    sessions.register(a_ref.device_key(), 2);
    sessions.register(b_ref.device_key(), 3);

    let before_revoke = std::fs::read(&path).unwrap();
    let revoke = writer.apply(Change::Revoke(a.approval.clone())).unwrap();
    let removed = gate.reload(&path, &mut sessions).unwrap();
    assert_eq!(removed.devices(), std::slice::from_ref(&a_ref));
    assert_eq!(removed.closed_count(), 2);
    assert_eq!(a.authorize(&gate), Err(Denied));
    assert_eq!(b.authorize(&gate), Ok(b_ref.clone()));
    assert!(!sessions.contains(a_ref.device_key(), 1));
    assert!(!sessions.contains(a_ref.device_key(), 2));
    assert!(sessions.contains(b_ref.device_key(), 3));

    let unchanged = gate.reload(&path, &mut sessions).unwrap();
    assert!(unchanged.devices().is_empty());
    assert_eq!(unchanged.closed_count(), 0);
    assert_eq!(a.authorize(&gate), Err(Denied));
    let after_revoke = std::fs::read(&path).unwrap();
    std::fs::write(&path, &before_revoke).unwrap();
    let failure = gate.reload(&path, &mut sessions).unwrap_err();
    assert!(matches!(failure.source_error(), WriterError::Rollback));
    assert_eq!(failure.removed().devices(), std::slice::from_ref(&b_ref));
    assert_eq!(failure.removed().closed_count(), 1);
    assert_eq!(a.authorize(&gate), Err(Denied));
    assert_eq!(b.authorize(&gate), Err(Denied));
    assert!(!sessions.contains(a_ref.device_key(), 1));
    assert!(!sessions.contains(a_ref.device_key(), 2));
    assert!(!sessions.contains(b_ref.device_key(), 3));
    assert_eq!(std::fs::read(&path).unwrap(), before_revoke);

    std::fs::write(&path, after_revoke).unwrap();
    let recovered = gate.reload(&path, &mut sessions).unwrap();
    assert!(recovered.devices().is_empty());
    assert_eq!(recovered.closed_count(), 0);
    assert_eq!(a.authorize(&gate), Err(Denied));
    assert_eq!(b.authorize(&gate), Ok(b_ref.clone()));
    sessions.register(b_ref.device_key(), 3);

    a.pair(&mut writer);
    assert_eq!(
        load(&path).unwrap().head.counter(),
        revoke.head.counter() + 1
    );
    let repaired = gate.reload(&path, &mut sessions).unwrap();
    assert!(repaired.devices().is_empty());
    assert_eq!(repaired.closed_count(), 0);
    assert_eq!(a.authorize(&gate), Ok(a_ref.clone()));
    assert!(!sessions.contains(a_ref.device_key(), 1));
    assert!(sessions.contains(b_ref.device_key(), 3));
}

#[test]
fn disconnected_session_is_not_counted_when_the_device_is_revoked() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let phone = Phone::new(1);
    phone.pair(&mut writer);
    let mut gate = RevocationGate::open(&path).unwrap();
    let identity = phone.authorize(&gate).unwrap();
    let key = identity.device_key();
    let mut sessions = MemorySessions::default();
    sessions.register(key, 1);
    sessions.register(key, 2);

    let registry: &mut dyn SessionRegistry = &mut sessions;
    registry.unregister(key, 1);
    assert!(!sessions.contains(key, 1));
    assert!(sessions.contains(key, 2));
    assert_eq!(phone.authorize(&gate), Ok(identity.clone()));

    writer
        .apply(Change::Revoke(phone.approval.clone()))
        .unwrap();
    let removed = gate.reload(&path, &mut sessions).unwrap();
    assert_eq!(removed.devices(), std::slice::from_ref(&identity));
    assert_eq!(removed.closed_count(), 1);
    assert!(!sessions.contains(key, 2));
    assert_eq!(phone.authorize(&gate), Err(Denied));
}

#[test]
fn duplicate_connection_key_is_refused_and_revocation_leaves_the_proof_denied() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let original = Phone::new(1);
    original.pair(&mut writer);
    let mut gate = RevocationGate::open(&path).unwrap();
    let old = original.authorize(&gate).unwrap();
    let mut sessions = MemorySessions::default();
    sessions.register(old.device_key(), 1);

    let mut duplicate = writer.devices().devices()[0].device().clone();
    duplicate.approval_key = Phone::new(1).approval;
    let duplicate = Device::new(duplicate, vec![]).unwrap();
    assert!(matches!(
        writer.apply(Change::Pair(duplicate)),
        Err(WriterError::DuplicateDevice)
    ));
    writer
        .apply(Change::Revoke(original.approval.clone()))
        .unwrap();
    let removed = gate.reload(&path, &mut sessions).unwrap();
    assert_eq!(removed.devices(), std::slice::from_ref(&old));
    assert_eq!(removed.closed_count(), 1);
    assert!(!sessions.contains(old.device_key(), 1));
    assert_eq!(original.authorize(&gate), Err(Denied));
}

#[test]
fn failed_reload_reports_every_device_and_closes_all_sessions() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let (a, b) = (Phone::new(1), Phone::new(2));
    a.pair(&mut writer);
    let older = std::fs::read(&path).unwrap();
    b.pair(&mut writer);
    let mut gate = RevocationGate::open(&path).unwrap();
    let (a_ref, b_ref) = (a.authorize(&gate).unwrap(), b.authorize(&gate).unwrap());
    let mut sessions = MemorySessions::default();
    sessions.register(a_ref.device_key(), 1);
    sessions.register(b_ref.device_key(), 1);

    std::fs::write(&path, b"not a registry").unwrap();
    let failure = gate.reload(&path, &mut sessions).unwrap_err();
    assert!(matches!(failure.source_error(), WriterError::Corrupt(_)));
    assert_eq!(failure.removed().devices().len(), 2);
    assert!(failure.removed().devices().contains(&a_ref));
    assert!(failure.removed().devices().contains(&b_ref));
    assert_eq!(failure.removed().closed_count(), 2);
    assert_eq!(a.authorize(&gate), Err(Denied));
    assert_eq!(b.authorize(&gate), Err(Denied));
    assert!(!sessions.contains(a_ref.device_key(), 1));
    assert!(!sessions.contains(b_ref.device_key(), 1));

    let missing = path.with_file_name("missing-registry.bin");
    let failure = gate.reload(&missing, &mut sessions).unwrap_err();
    assert!(matches!(failure.source_error(), WriterError::Missing));
    assert!(failure.removed().devices().is_empty());
    assert_eq!(failure.removed().closed_count(), 0);
    assert_eq!(a.authorize(&gate), Err(Denied));

    std::fs::write(&path, &older).unwrap();
    let failure = gate.reload(&path, &mut sessions).unwrap_err();
    assert!(matches!(failure.source_error(), WriterError::Rollback));
    assert!(failure.removed().devices().is_empty());
    assert_eq!(failure.removed().closed_count(), 0);
    assert_eq!(a.authorize(&gate), Err(Denied));
    assert_eq!(b.authorize(&gate), Err(Denied));
    assert!(!sessions.contains(a_ref.device_key(), 1));
    assert!(!sessions.contains(b_ref.device_key(), 1));
    assert_eq!(std::fs::read(&path).unwrap(), older);
}

#[test]
fn changed_approval_key_closes_sessions_for_the_old_binding() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let original = Phone::new(1);
    original.pair(&mut writer);
    let mut gate = RevocationGate::open(&path).unwrap();
    let old = original.authorize(&gate).unwrap();
    let mut sessions = MemorySessions::default();
    sessions.register(old.device_key(), 1);

    writer
        .apply(Change::Revoke(original.approval.clone()))
        .unwrap();
    let replacement = Phone::new(1);
    assert!(replacement.approval != original.approval);
    replacement.pair(&mut writer);
    let removed = gate.reload(&path, &mut sessions).unwrap();
    assert_eq!(removed.devices(), std::slice::from_ref(&old));
    assert_eq!(removed.closed_count(), 1);
    assert!(!sessions.contains(old.device_key(), 1));
    let current = original.authorize(&gate).unwrap();
    assert_eq!(current.device_key(), old.device_key());
    assert!(current.approval_key() == &replacement.approval);
}

#[test]
fn reload_refuses_a_fork_at_the_same_counter() {
    let (dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let fork_path = dir.path().join("fork.bin");
    std::fs::copy(&path, &fork_path).unwrap();
    let mut fork = RegistryWriter::open(&fork_path, &signer).unwrap();
    let (a, b) = (Phone::new(1), Phone::new(2));
    a.pair(&mut writer);
    b.pair(&mut fork);
    let original_head = load(&path).unwrap().head;
    let fork_head = load(&fork_path).unwrap().head;
    assert_eq!(fork_head.counter(), original_head.counter());
    assert_ne!(fork_head, original_head);

    let mut gate = RevocationGate::open(&path).unwrap();
    let identity = a.authorize(&gate).unwrap();
    let mut sessions = MemorySessions::default();
    sessions.register(identity.device_key(), 1);
    let failure = gate.reload(&fork_path, &mut sessions).unwrap_err();
    assert!(matches!(failure.source_error(), WriterError::Rollback));
    assert_eq!(failure.removed().devices(), std::slice::from_ref(&identity));
    assert_eq!(failure.removed().closed_count(), 1);
    assert!(!sessions.contains(identity.device_key(), 1));
    assert_eq!(a.authorize(&gate), Err(Denied));
    assert_eq!(b.authorize(&gate), Err(Denied));
}

#[test]
fn edited_device_key_bytes_fail_closed_without_rewriting_the_registry() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let (a, b) = (Phone::new(1), Phone::new(2));
    a.pair(&mut writer);
    b.pair(&mut writer);
    let original = std::fs::read(&path).unwrap();
    // Both entries use the same label and an empty allowlist, hence equal widths.
    let end = original.len();
    let entry = 163 + "phone".len() - 1;
    let first_key = original[end - entry - DEVICE_SPKI_LEN..end - entry].to_vec();
    for edit in ["invalid DER", "different valid SPKI", "duplicate SPKI"] {
        let mut gate = RevocationGate::open(&path).unwrap();
        let mut sessions = MemorySessions::default();
        let ak = a.authorize(&gate).unwrap().device_key();
        let bk = b.authorize(&gate).unwrap().device_key();
        sessions.register(ak, 1);
        sessions.register(bk, 2);
        let mut edited = original.clone();
        match edit {
            "invalid DER" => edited[end - DEVICE_SPKI_LEN] ^= 1,
            "different valid SPKI" => {
                edited[end - DEVICE_SPKI_LEN..].copy_from_slice(Phone::new(3).public.as_bytes())
            }
            _ => edited[end - DEVICE_SPKI_LEN..].copy_from_slice(&first_key),
        }
        std::fs::write(&path, &edited).unwrap();
        let error = gate.reload(&path, &mut sessions).unwrap_err();
        assert!(matches!(
            (edit, error.source_error()),
            ("invalid DER", WriterError::BadList(_))
                | ("different valid SPKI", WriterError::DevicesDigestMismatch)
                | ("duplicate SPKI", WriterError::DuplicateDevice)
        ));
        assert_eq!(error.removed().closed_count(), 2);
        assert!(!sessions.contains(ak, 1));
        assert!(!sessions.contains(bk, 2));
        assert_eq!(a.authorize(&gate).unwrap_err().to_string(), "unauthorized");
        assert_eq!(b.authorize(&gate), Err(Denied));
        assert_eq!(std::fs::read(&path).unwrap(), edited);
        std::fs::write(&path, &original).unwrap();
    }
}

#[test]
fn fixture_genesis_relabelled_as_production_is_rejected() {
    let (_dir, path, signer) = fixture();
    RegistryWriter::create_fixture(&path, &signer).unwrap();
    assert!(gentle_remote_registry_writer::load_fixture(&path).is_ok());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[..4].copy_from_slice(b"GRRG");
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(load(&path), Err(WriterError::Registry(_))));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[test]
fn signed_unverified_registry_fails_startup_and_closes_live_sessions_on_reload() {
    let (dir, path, signer) = fixture();
    let phone = Phone::new(1);
    let mut writer = create(&path, &signer);
    let negative = dir.path().join("negative.bin");
    let (mut negative_writer, _) = RegistryWriter::create_fixture(&negative, &signer).unwrap();
    let unverified = TrustedDevice {
        device_key: phone.public,
        approval_key: phone.approval.clone(),
        claimed_level: ClaimedSecurityLevel::StrongBox,
        label: DeviceLabel::new("phone").unwrap(),
        attestation_verified: false,
    };
    assert!(matches!(
        Device::new(unverified.clone(), vec![]),
        Err(WriterError::BadList("device attestation is unverified"))
    ));
    let device = Device::new_fixture(unverified, vec![]).unwrap();
    let verified = std::fs::read(&path).unwrap();
    let counter = writer.next_counter();
    assert!(matches!(
        writer.apply(Change::Pair(device.clone())),
        Err(WriterError::BadList("device attestation is unverified"))
    ));
    assert_eq!(writer.next_counter(), counter);
    assert_eq!(std::fs::read(&path).unwrap(), verified);
    let mut record = negative_writer.apply(Change::Pair(device)).unwrap().record;
    assert!(matches!(load(&negative), Err(WriterError::Corrupt(_))));
    let mut bytes = std::fs::read(&negative).unwrap();
    // Rebuild the legacy GRRG chain: keep the production genesis and sign the
    // unverified list in the production context so the policy check is reached.
    let len = record.encode().len();
    record.prev = *writer.head().digest();
    record.signature = signer
        .sign(&record.encode()[..len - record.signature.len()])
        .unwrap();
    bytes[..4].copy_from_slice(b"GRRG");
    bytes[9..9 + len].copy_from_slice(&verified[9..9 + len]);
    bytes[9 + len..9 + 2 * len].copy_from_slice(&record.encode());
    phone.pair(&mut writer);
    std::fs::write(&negative, bytes).unwrap();

    let mut gate = RevocationGate::open(&path).unwrap();
    let identity = phone.authorize(&gate).unwrap();
    let mut sessions = MemorySessions::default();
    sessions.register(identity.device_key(), 1);
    let before = std::fs::read(&negative).unwrap();
    assert!(matches!(load(&negative), Err(WriterError::BadList(_))));
    assert!(matches!(
        RevocationGate::open(&negative),
        Err(WriterError::BadList("device attestation is unverified"))
    ));
    let error = gate.reload(&negative, &mut sessions).unwrap_err();
    assert!(matches!(error.source_error(), WriterError::BadList(_)));
    assert_eq!(error.removed().devices(), std::slice::from_ref(&identity));
    assert_eq!(error.removed().closed_count(), 1);
    assert_eq!(phone.authorize(&gate), Err(Denied));
    assert!(!sessions.contains(identity.device_key(), 1));
    assert_eq!(std::fs::read(&negative).unwrap(), before);
}

#[test]
fn missing_file_then_higher_fork_cannot_replace_a_retained_head() {
    let (dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let fork_path = dir.path().join("fork.bin");
    std::fs::copy(&path, &fork_path).unwrap();
    let mut fork = RegistryWriter::open(&fork_path, &signer).unwrap();
    let (a, b, c) = (Phone::new(1), Phone::new(2), Phone::new(3));
    a.pair(&mut writer);
    b.pair(&mut fork);
    c.pair(&mut fork);
    assert!(load(&fork_path).unwrap().head.counter() > load(&path).unwrap().head.counter());
    let mut gate = RevocationGate::open(&path).unwrap();
    let mut sessions = MemorySessions::default();
    let key = a.authorize(&gate).unwrap().device_key();
    sessions.register(key, 1);
    let missing = dir.path().join("missing.bin");
    let err = gate.reload(&missing, &mut sessions).unwrap_err();
    assert!(matches!(err.source_error(), WriterError::Missing));
    assert!(!missing.exists());
    assert_eq!(err.removed().closed_count(), 1);
    assert!(!sessions.contains(key, 1));
    let before = std::fs::read(&fork_path).unwrap();
    for _ in 0..2 {
        let err = gate.reload(&fork_path, &mut sessions).unwrap_err();
        assert!(matches!(err.source_error(), WriterError::Rollback));
        assert_eq!(a.authorize(&gate), Err(Denied));
        assert_eq!(b.authorize(&gate), Err(Denied));
        assert_eq!(std::fs::read(&fork_path).unwrap(), before);
    }
    gate.reload(&path, &mut sessions).unwrap();
    assert_eq!(a.authorize(&gate).unwrap().device_key(), key);
}

#[test]
fn reload_from_follows_the_load_it_is_given_not_the_file() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let (a, b) = (Phone::new(1), Phone::new(2));
    a.pair(&mut writer);
    b.pair(&mut writer);
    let older = load(&path).unwrap();
    let mut gate = RevocationGate::open(&path).unwrap();
    let (a_ref, b_ref) = (a.authorize(&gate).unwrap(), b.authorize(&gate).unwrap());
    let mut sessions = MemorySessions::default();
    sessions.register(a_ref.device_key(), 1);
    sessions.register(b_ref.device_key(), 2);

    writer.apply(Change::Revoke(a.approval.clone())).unwrap();
    let newer = load(&path).unwrap();
    // The file changes after the load; the gate must apply the load, never re-read the file.
    std::fs::write(&path, b"not a registry").unwrap();
    let removed = gate.reload_from(Ok(newer), &mut sessions).unwrap();
    assert_eq!(removed.devices(), std::slice::from_ref(&a_ref));
    assert_eq!(removed.closed_count(), 1);
    assert_eq!(a.authorize(&gate), Err(Denied));
    assert_eq!(b.authorize(&gate), Ok(b_ref.clone()));
    assert!(sessions.contains(b_ref.device_key(), 2));

    // A load that does not extend the last accepted head is refused like a file would be.
    let failure = gate.reload_from(Ok(older), &mut sessions).unwrap_err();
    assert!(matches!(failure.source_error(), WriterError::Rollback));
    assert_eq!(failure.removed().closed_count(), 1);
    assert_eq!(b.authorize(&gate), Err(Denied));
    assert!(!sessions.contains(b_ref.device_key(), 2));
}

#[test]
fn reload_from_a_failed_load_denies_everyone_and_closes_every_session() {
    let (_dir, path, signer) = fixture();
    let mut writer = create(&path, &signer);
    let phone = Phone::new(1);
    phone.pair(&mut writer);
    let mut gate = RevocationGate::open(&path).unwrap();
    let identity = phone.authorize(&gate).unwrap();
    let mut sessions = MemorySessions::default();
    sessions.register(identity.device_key(), 1);

    let failure = gate
        .reload_from(Err(WriterError::Missing), &mut sessions)
        .unwrap_err();
    assert!(matches!(failure.source_error(), WriterError::Missing));
    assert_eq!(failure.removed().devices(), std::slice::from_ref(&identity));
    assert_eq!(failure.removed().closed_count(), 1);
    assert_eq!(phone.authorize(&gate), Err(Denied));
    // The head survives the failure: the same chain loads again.
    let removed = gate
        .reload_from(Ok(load(&path).unwrap()), &mut sessions)
        .unwrap();
    assert!(removed.devices().is_empty());
    assert_eq!(phone.authorize(&gate), Ok(identity));
}
