use ed25519_dalek::SigningKey;
use gentle_remote_e2ee::{Purpose, Zeroizing, sign_device_proof};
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
    seed: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    approval: ApprovalKey,
}

impl Phone {
    fn new(seed: u8) -> Self {
        let seed = Zeroizing::new([seed; 32]);
        Self {
            public: SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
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
            &self.public,
            &sign_device_proof(&self.seed, Purpose::Auth, &TRANSCRIPT),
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
    assert!(identity.device_key().as_bytes() == &phone.public);
    assert!(identity.approval_key() == &phone.approval);
    let wrong_transcript = sign_device_proof(&phone.seed, Purpose::Auth, &[43; 32]);
    assert_eq!(
        gate.authorize(&TRANSCRIPT, &phone.public, &wrong_transcript),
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
}
