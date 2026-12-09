//! Registry writer behaviour, through the public API only, with the software test signer and
//! a signer that fails on demand.

#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_signer::{SignError, Signer, SoftwareSigner, prove_rotation};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_phone_pin::{Checked, Head, Pin, Reply};
use gentle_remote_registry::{RegistryError, verify_chain};
use gentle_remote_registry_writer::{
    Change, Device, DeviceList, LIST_TAG, RegistryWriter, WriterError, fingerprint, load,
};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::path::{Path, PathBuf};

/// A software signer whose presence can be switched off, counting every sign call.
struct Gate {
    inner: SoftwareSigner,
    mode: Cell<u8>, // 0 ok, 1 presence not given, 2 cancelled, 3 other error
    calls: Cell<usize>,
}

impl Gate {
    fn new() -> Self {
        Self {
            inner: SoftwareSigner::generate(),
            mode: Cell::new(0),
            calls: Cell::new(0),
        }
    }
}

impl Signer for Gate {
    fn public_key(&self) -> [u8; 65] {
        self.inner.public_key()
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], SignError> {
        self.calls.set(self.calls.get() + 1);
        match self.mode.get() {
            0 => self.inner.sign(msg),
            1 => Err(SignError::PresenceNotGiven),
            2 => Err(SignError::Cancelled),
            _ => Err(SignError::Internal("test failure")),
        }
    }
}

fn trusted(label: &str, level: ClaimedSecurityLevel, verified: bool) -> TrustedDevice {
    let key = SoftwareSigner::generate().public_key();
    TrustedDevice {
        device_key: registry_keys::device_key(&key),
        approval_key: ApprovalKey::from_sec1(&key).unwrap(),
        claimed_level: level,
        label: DeviceLabel::new(label).unwrap(),
        attestation_verified: verified,
    }
}

fn phone(label: &str) -> Device {
    Device::new(
        trusted(label, ClaimedSecurityLevel::StrongBox, true),
        vec![],
    )
    .unwrap()
}

fn paths() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    (dir, path)
}

fn genesis<'a>(gate: &'a Gate, path: &Path) -> RegistryWriter<'a> {
    RegistryWriter::create(path, gate, DeviceList::default())
        .unwrap()
        .0
}

fn pin_of(a: &gentle_remote_registry_writer::Applied) -> Pin {
    Pin::from_pairing(&a.record.encode(), &a.record.digest()).unwrap()
}

fn assert_phone_follows(pin: &Pin, path: &Path) -> Pin {
    let loaded = load(path).unwrap();
    let head = loaded.records.last().unwrap();
    let rest: Vec<_> = loaded
        .records
        .iter()
        .filter(|r| r.counter > pin.counter)
        .cloned()
        .collect();
    let reply = Reply::Page {
        head: Head {
            counter: head.counter,
            digest: head.digest(),
        },
        records: &rest,
    };
    match pin.check_next_page(reply).unwrap() {
        Checked::Done(p) => p,
        other => panic!("expected Done, got {other:?}"),
    }
}

#[test]
fn genesis_is_self_signed_verifies_and_pins() {
    let (_d, path) = paths();
    let gate = Gate::new();
    let (w, applied) = RegistryWriter::create(&path, &gate, DeviceList::default()).unwrap();
    assert_eq!(applied.head.counter(), 1);
    assert_eq!(w.next_counter(), 2);
    assert_eq!(applied.record.prev, [0u8; 32]);
    assert_eq!(
        applied.record.key.to_sec1_point(false).as_bytes(),
        &gate.public_key()
    );
    let loaded = load(&path).unwrap();
    let head = verify_chain(&loaded.records).unwrap();
    assert_eq!(head, applied.head);
    assert_eq!(head.devices(), Some(&loaded.devices.digest()));
    assert_eq!(pin_of(&applied).counter, 1);
    assert_eq!(gate.calls.get(), 1);
}

#[test]
fn fingerprint_is_sixteen_groups_of_four_hex_matching_pairing() {
    let key = SoftwareSigner::generate().public_key();
    let f = fingerprint(&key);
    assert_eq!(
        f,
        ApprovalKey::from_sec1(&key)
            .unwrap()
            .fingerprint()
            .to_string()
    );
    let groups: Vec<&str> = f.split(' ').collect();
    assert_eq!(groups.len(), 16);
    assert!(groups.iter().all(|g| {
        g.len() == 4
            && g.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }));
    let (_d, path) = paths();
    let gate = Gate::new();
    let (_, applied) = RegistryWriter::create(&path, &gate, DeviceList::default()).unwrap();
    assert_eq!(applied.fingerprint, fingerprint(&gate.public_key()));
}

#[test]
fn create_refuses_an_existing_registry_and_never_signs() {
    let (_d, path) = paths();
    let gate = Gate::new();
    genesis(&gate, &path);
    let before = std::fs::read(&path).unwrap();
    let calls = gate.calls.get();
    let other = Gate::new();
    let err = RegistryWriter::create(&path, &other, DeviceList::default())
        .err()
        .unwrap();
    assert!(matches!(err, WriterError::AlreadyExists), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(other.calls.get(), 0);
    assert_eq!(gate.calls.get(), calls);
}

#[test]
fn create_without_presence_writes_nothing() {
    for mode in 1..=3 {
        let (dir, path) = paths();
        let gate = Gate::new();
        gate.mode.set(mode);
        let err = RegistryWriter::create(&path, &gate, DeviceList::default())
            .err()
            .unwrap();
        assert!(matches!(err, WriterError::Sign(_)), "{err:?}");
        assert!(!path.exists());
        // Only the (persistent, empty) lock file is left, never a temp file.
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["registry.bin.lock"], "no temp file left");
    }
}

#[cfg(unix)]
#[test]
fn registry_file_is_mode_0600() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, path) = paths();
    let gate = Gate::new();
    let mut w = genesis(&gate, &path);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    w.apply(Change::Pair(phone("one"))).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn pair_appends_a_record_signed_by_the_current_key() {
    let (_d, path) = paths();
    let gate = Gate::new();
    let (mut w, g) = RegistryWriter::create(&path, &gate, DeviceList::default()).unwrap();
    let pin = pin_of(&g);
    let dev = Device::new(
        trusted("Pixel", ClaimedSecurityLevel::TrustedEnvironment, true),
        vec!["host.info".into()],
    )
    .unwrap();
    let a = w.apply(Change::Pair(dev.clone())).unwrap();
    assert_eq!(a.head.counter(), 2);
    assert_eq!(a.record.prev, g.record.digest());
    assert_eq!(a.fingerprint, fingerprint(&gate.public_key()));
    let loaded = load(&path).unwrap();
    assert_eq!(loaded.records.len(), 2);
    assert_eq!(verify_chain(&loaded.records).unwrap(), a.head);
    assert_eq!(loaded.devices.devices(), &[dev]);
    assert_eq!(a.record.devices, loaded.devices.digest());
    assert_ne!(a.record.devices, g.record.devices);
    assert_eq!(assert_phone_follows(&pin, &path).counter, 2);
    assert_eq!(*RegistryWriter::open(&path, &gate).unwrap().head(), a.head);
}

#[test]
fn pairing_the_same_key_twice_is_refused_and_nothing_is_written() {
    let (_d, path) = paths();
    let gate = Gate::new();
    let mut w = genesis(&gate, &path);
    let dev = phone("one");
    w.apply(Change::Pair(dev.clone())).unwrap();
    let before = std::fs::read(&path).unwrap();
    let calls = gate.calls.get();
    let err = w.apply(Change::Pair(dev)).unwrap_err();
    assert!(matches!(err, WriterError::DuplicateDevice), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(gate.calls.get(), calls, "refused before presence is asked");
}

#[test]
fn revoke_removes_the_device_and_changes_the_digest() {
    let (_d, path) = paths();
    let gate = Gate::new();
    let mut w = genesis(&gate, &path);
    let (a, b) = (phone("a"), phone("b"));
    w.apply(Change::Pair(a.clone())).unwrap();
    let paired = w.apply(Change::Pair(b.clone())).unwrap();
    let pin = pin_of(&paired);
    let r = w
        .apply(Change::Revoke(a.device().approval_key.clone()))
        .unwrap();
    assert_eq!(r.head.counter(), 4);
    let loaded = load(&path).unwrap();
    assert_eq!(loaded.devices.devices(), &[b]);
    assert_ne!(r.record.devices, paired.record.devices);
    assert_eq!(verify_chain(&loaded.records).unwrap(), r.head);
    assert_eq!(assert_phone_follows(&pin, &path).counter, 4);

    let before = std::fs::read(&path).unwrap();
    let calls = gate.calls.get();
    let err = w
        .apply(Change::Revoke(a.device().approval_key.clone()))
        .unwrap_err();
    assert!(matches!(err, WriterError::UnknownDevice), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(gate.calls.get(), calls);
}

#[test]
fn revoke_leaves_the_other_devices_unchanged_and_refuses_a_stale_head() {
    let (_d, path) = paths();
    let gate = Gate::new();
    let mut w = genesis(&gate, &path);
    let (a, b, c) = (phone("a"), phone("b"), phone("c"));
    for p in [&a, &b] {
        w.apply(Change::Pair(p.clone())).unwrap();
    }
    let seen = {
        let head = load(&path).unwrap().head;
        (head.counter(), *head.digest())
    };
    // Another change lands after the head was read: the revocation built on it is refused.
    w.apply(Change::Pair(c.clone())).unwrap();
    let before = std::fs::read(&path).unwrap();
    let calls = gate.calls.get();
    let err = w
        .apply_if_head_equals(
            Change::Revoke(a.device().approval_key.clone()),
            seen,
            || true,
        )
        .unwrap_err();
    assert!(matches!(err, WriterError::Conflict), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(gate.calls.get(), calls, "refused before signing");

    let now = load(&path).unwrap().head;
    let head = (now.counter(), *now.digest());
    let applied = w
        .apply_if_head_equals(
            Change::Revoke(a.device().approval_key.clone()),
            head,
            || true,
        )
        .unwrap();
    let loaded = load(&path).unwrap();
    let mut expected = vec![b, c];
    expected.sort_by_key(|d| Sha256::digest(d.device().approval_key.as_bytes()).to_vec());
    assert_eq!(loaded.devices.devices(), expected.as_slice());
    assert_eq!(verify_chain(&loaded.records).unwrap(), applied.head);
}

#[test]
fn set_allowlist_replaces_the_list_sorted_and_refuses_bad_names() {
    let (_d, path) = paths();
    let gate = Gate::new();
    let mut w = genesis(&gate, &path);
    let dev = phone("a");
    let key = dev.device().approval_key.clone();
    w.apply(Change::Pair(dev)).unwrap();
    let a = w
        .apply(Change::SetAllowlist {
            key: key.clone(),
            allowlist: vec!["session.list".into(), "host.info".into()],
        })
        .unwrap();
    let loaded = load(&path).unwrap();
    assert_eq!(
        loaded.devices.get(&key).unwrap().allowlist(),
        ["host.info".to_string(), "session.list".to_string()]
    );
    assert_eq!(verify_chain(&loaded.records).unwrap(), a.head);

    let before = std::fs::read(&path).unwrap();
    for bad in [
        vec!["Host.Info".to_string()],
        vec![String::new()],
        vec!["x".repeat(65)],
        vec!["a b".into()],
        vec!["a".into(), "a".into()],
    ] {
        let err = w
            .apply(Change::SetAllowlist {
                key: key.clone(),
                allowlist: bad,
            })
            .unwrap_err();
        assert!(matches!(err, WriterError::BadList(_)), "{err:?}");
    }
    let unknown = ApprovalKey::from_sec1(&SoftwareSigner::generate().public_key()).unwrap();
    let err = w
        .apply(Change::SetAllowlist {
            key: unknown,
            allowlist: vec![],
        })
        .unwrap_err();
    assert!(matches!(err, WriterError::UnknownDevice), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn rotation_is_signed_by_the_old_key_and_carries_the_new_one() {
    let (_d, path) = paths();
    let (old, new) = (Gate::new(), Gate::new());
    let mut w = genesis(&old, &path);
    let paired = w.apply(Change::Pair(phone("a"))).unwrap();
    let pin = pin_of(&paired);
    let proof = prove_rotation(&new, &old.public_key(), w.next_counter()).unwrap();
    let a = w
        .apply(Change::Rotate {
            new_key: new.public_key(),
            proof: Some(proof),
        })
        .unwrap();
    assert_eq!(
        a.record.devices, paired.record.devices,
        "rotation leaves the device list alone"
    );
    assert_eq!(
        a.fingerprint,
        fingerprint(&new.public_key()),
        "terminal shows the new key"
    );
    let loaded = load(&path).unwrap();
    let head = verify_chain(&loaded.records).unwrap();
    assert_eq!(
        head.key().to_sec1_point(false).as_bytes(),
        &new.public_key()
    );
    let followed = assert_phone_follows(&pin, &path);
    assert_eq!(followed.key, *head.key());

    // The old key can no longer write; the new key can.
    let err = RegistryWriter::open(&path, &old)
        .unwrap()
        .apply(Change::Pair(phone("b")))
        .unwrap_err();
    assert!(matches!(err, WriterError::SignerMismatch), "{err:?}");
    let mut w2 = RegistryWriter::open(&path, &new).unwrap();
    w2.apply(Change::Pair(phone("b"))).unwrap();
    verify_chain(&load(&path).unwrap().records).unwrap();
}

#[test]
fn rotation_without_a_valid_proof_is_refused_and_nothing_is_written() {
    let (_d, path) = paths();
    let (old, new, other) = (Gate::new(), Gate::new(), Gate::new());
    let mut w = genesis(&old, &path);
    w.apply(Change::Pair(phone("a"))).unwrap();
    let before = std::fs::read(&path).unwrap();
    let same = prove_rotation(&old, &old.public_key(), w.next_counter()).unwrap();
    let calls = old.calls.get();
    let n = w.next_counter();
    let good = prove_rotation(&new, &old.public_key(), n).unwrap();
    let cases: Vec<(Change, &str)> = vec![
        (
            Change::Rotate {
                new_key: new.public_key(),
                proof: None,
            },
            "missing",
        ),
        (
            Change::Rotate {
                new_key: new.public_key(),
                proof: Some(prove_rotation(&new, &old.public_key(), n + 1).unwrap()),
            },
            "wrong counter",
        ),
        (
            Change::Rotate {
                new_key: new.public_key(),
                proof: Some(prove_rotation(&other, &old.public_key(), n).unwrap()),
            },
            "other key",
        ),
        (
            Change::Rotate {
                new_key: other.public_key(),
                proof: Some(good),
            },
            "proof for another new key",
        ),
        (
            Change::Rotate {
                new_key: new.public_key(),
                proof: Some([0u8; 64]),
            },
            "garbage",
        ),
        (
            Change::Rotate {
                new_key: [4u8; 65],
                proof: Some(good),
            },
            "invalid point",
        ),
    ];
    for (change, what) in cases {
        let err = w.apply(change).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::MissingRotationProof | WriterError::Rotation(_)
            ),
            "{what}: {err:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "{what}");
    }
    let err = w
        .apply(Change::Rotate {
            new_key: old.public_key(),
            proof: Some(same),
        })
        .unwrap_err();
    assert!(matches!(err, WriterError::RotationToSameKey), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(old.calls.get(), calls, "refused before presence is asked");
}

#[test]
fn a_signing_failure_writes_nothing_for_every_change_kind() {
    for mode in 1..=3 {
        let (_d, path) = paths();
        let (gate, new) = (Gate::new(), Gate::new());
        let mut w = genesis(&gate, &path);
        let dev = phone("a");
        w.apply(Change::Pair(dev.clone())).unwrap();
        let before = std::fs::read(&path).unwrap();
        let head = w.head().clone();
        gate.mode.set(mode);
        let proof = prove_rotation(&new, &gate.public_key(), w.next_counter()).unwrap();
        let changes = vec![
            Change::Pair(phone("b")),
            Change::Revoke(dev.device().approval_key.clone()),
            Change::SetAllowlist {
                key: dev.device().approval_key.clone(),
                allowlist: vec!["x".into()],
            },
            Change::Rotate {
                new_key: new.public_key(),
                proof: Some(proof),
            },
        ];
        for c in changes {
            let err = w.apply(c).unwrap_err();
            assert!(matches!(err, WriterError::Sign(_)), "{err:?}");
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_eq!(*w.head(), head);
        }
        gate.mode.set(0);
        assert_eq!(w.apply(Change::Pair(phone("b"))).unwrap().head.counter(), 3);
    }
}

#[test]
fn a_signature_that_does_not_verify_is_not_written() {
    struct Liar(SoftwareSigner);
    impl Signer for Liar {
        fn public_key(&self) -> [u8; 65] {
            self.0.public_key()
        }
        fn sign(&self, _msg: &[u8]) -> Result<[u8; 64], SignError> {
            self.0.sign(b"another message")
        }
    }
    let (_d, path) = paths();
    let liar = Liar(SoftwareSigner::generate());
    let err = RegistryWriter::create(&path, &liar, DeviceList::default())
        .err()
        .unwrap();
    assert!(
        matches!(
            err,
            WriterError::Registry(RegistryError::BadSignature { .. })
        ),
        "{err:?}"
    );
    assert!(!path.exists());
}

#[test]
fn a_tampered_registry_is_refused_before_signing() {
    let (_d, path) = paths();
    let gate = Gate::new();
    let mut w = genesis(&gate, &path);
    w.apply(Change::Pair(phone("a"))).unwrap();
    w.apply(Change::Pair(phone("b"))).unwrap();
    let good = std::fs::read(&path).unwrap();
    let calls = gate.calls.get();
    let list_start = 4 + 1 + 4 + 3 * 233;
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for at in [
        0,
        4,
        5,
        9,
        9 + 233 + 40,
        9 + 233 + 233 - 1,
        list_start - 1,
        list_start,
        list_start + 40,
        good.len() - 1,
    ] {
        let mut b = good.clone();
        b[at] ^= 1;
        cases.push((format!("flip byte {at}"), b));
    }
    cases.push(("truncated".into(), good[..good.len() - 1].to_vec()));
    cases.push(("trailing byte".into(), [good.clone(), vec![0]].concat()));
    cases.push(("empty".into(), vec![]));
    for (what, bytes) in cases {
        std::fs::write(&path, &bytes).unwrap();
        assert!(RegistryWriter::open(&path, &gate).is_err(), "open: {what}");
        let err = w.apply(Change::Pair(phone("c"))).unwrap_err();
        assert!(!matches!(err, WriterError::Sign(_)), "{what}: {err:?}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "{what}: file untouched"
        );
        assert_eq!(gate.calls.get(), calls, "{what}: never signed");
    }
}

#[test]
fn a_device_list_that_does_not_match_the_head_digest_is_refused() {
    let (_d, path) = paths();
    let gate = Gate::new();
    let mut w = genesis(&gate, &path);
    w.apply(Change::Pair(phone("a"))).unwrap();
    // Swap in a different, valid list with the same chain.
    let loaded = load(&path).unwrap();
    let other = DeviceList::new(vec![phone("evil")]).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(4 + 1 + 4 + 2 * 233);
    bytes.extend_from_slice(&other.encode());
    std::fs::write(&path, &bytes).unwrap();
    assert_ne!(other.digest(), loaded.devices.digest());
    let err = load(&path).unwrap_err();
    assert!(matches!(err, WriterError::DevicesDigestMismatch), "{err:?}");
    let err = w.apply(Change::Pair(phone("c"))).unwrap_err();
    assert!(matches!(err, WriterError::DevicesDigestMismatch), "{err:?}");
}

#[test]
fn a_missing_registry_is_refused() {
    let (_d, path) = paths();
    let gate = Gate::new();
    assert!(matches!(load(&path).unwrap_err(), WriterError::Missing));
    assert!(matches!(
        RegistryWriter::open(&path, &gate).err().unwrap(),
        WriterError::Missing
    ));
}

#[cfg(unix)]
#[test]
fn a_symlinked_registry_is_refused() {
    let (d, path) = paths();
    let gate = Gate::new();
    genesis(&gate, &path);
    let link = d.path().join("link.bin");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(matches!(load(&link).unwrap_err(), WriterError::NotRegular));
}

/// Hand-built bytes of one entry, independent of the crate's encoder.
fn entry(t: &TrustedDevice, allow: &[&str]) -> Vec<u8> {
    let mut e = t.approval_key.as_bytes().to_vec();
    e.push(match t.claimed_level {
        ClaimedSecurityLevel::TrustedEnvironment => 1,
        ClaimedSecurityLevel::StrongBox => 2,
    });
    e.push(u8::from(t.attestation_verified));
    e.extend_from_slice(&(t.label.as_str().len() as u16).to_be_bytes());
    e.extend_from_slice(t.label.as_str().as_bytes());
    e.extend_from_slice(&(allow.len() as u16).to_be_bytes());
    for a in allow {
        e.push(a.len() as u8);
        e.extend_from_slice(a.as_bytes());
    }
    e.extend_from_slice(t.device_key.as_bytes());
    e
}

#[test]
fn the_device_list_encoding_matches_the_documented_bytes() {
    assert_eq!(LIST_TAG, b"gentle-remote/v2/devices-list");
    let a = trusted("Pixel é", ClaimedSecurityLevel::StrongBox, true);
    let b = trusted("Old", ClaimedSecurityLevel::TrustedEnvironment, true);
    let mut want = vec![
        (
            Sha256::digest(a.approval_key.as_bytes()),
            entry(&a, &["a-b_c.1", "host.info"]),
        ),
        (Sha256::digest(b.approval_key.as_bytes()), entry(&b, &[])),
    ];
    want.sort_by_key(|x| x.0);
    let mut expected = LIST_TAG.to_vec();
    expected.extend_from_slice(&2u32.to_be_bytes());
    for (_, e) in &want {
        expected.extend_from_slice(e);
    }
    // Input order and allowlist order do not matter.
    let list = DeviceList::new(vec![
        Device::new(b.clone(), vec![]).unwrap(),
        Device::new(a.clone(), vec!["host.info".into(), "a-b_c.1".into()]).unwrap(),
    ])
    .unwrap();
    assert_eq!(list.encode(), expected);
    assert_eq!(
        list.digest().as_slice(),
        Sha256::digest(&expected).as_slice()
    );
    assert_eq!(DeviceList::decode(&expected).unwrap(), list);
    // The empty list is the tag and a zero count.
    let mut empty = LIST_TAG.to_vec();
    empty.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(DeviceList::default().encode(), empty);
}

#[test]
fn duplicate_connection_keys_are_refused_without_signing_or_writing() {
    let a = phone("a");
    let mut duplicate = phone("b").device().clone();
    duplicate.device_key = a.device().device_key;
    let b = Device::new(duplicate, vec![]).unwrap();

    let mut entries = [a.device(), b.device()];
    entries.sort_by_key(|d| Sha256::digest(d.approval_key.as_bytes()));
    let mut bytes = [LIST_TAG, &2u32.to_be_bytes()].concat();
    bytes.extend(entries.into_iter().flat_map(|d| entry(d, &[])));
    let decoded = DeviceList::decode(&bytes).err();
    let constructed = DeviceList::new(vec![a.clone(), b.clone()]).err();

    let (_dir, path) = paths();
    let signer = Gate::new();
    let mut writer = genesis(&signer, &path);
    writer.apply(Change::Pair(a)).unwrap();
    let before = std::fs::read(&path).unwrap();
    let counter = writer.head().counter();
    signer.calls.set(0);
    let paired = writer.apply(Change::Pair(b)).err();
    for error in [constructed, decoded, paired] {
        assert!(matches!(error, Some(WriterError::DuplicateDevice)));
    }
    assert_eq!(signer.calls.get(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(writer.head().counter(), counter);
}

#[test]
fn duplicate_keys_and_non_canonical_lists_are_refused() {
    let a = trusted("a", ClaimedSecurityLevel::StrongBox, true);
    let dup = vec![
        Device::new(a.clone(), vec![]).unwrap(),
        Device::new(a.clone(), vec!["x".into()]).unwrap(),
    ];
    assert!(matches!(
        DeviceList::new(dup),
        Err(WriterError::DuplicateDevice)
    ));
    assert!(matches!(
        Device::new(a.clone(), vec!["x".into(), "x".into()]),
        Err(WriterError::BadList(_))
    ));

    let b = trusted("b", ClaimedSecurityLevel::StrongBox, true);
    let mut pair = [
        (Sha256::digest(a.approval_key.as_bytes()), entry(&a, &[])),
        (Sha256::digest(b.approval_key.as_bytes()), entry(&b, &[])),
    ];
    pair.sort_by_key(|x| x.0);
    let header = |n: u32| [LIST_TAG.to_vec(), n.to_be_bytes().to_vec()].concat();
    let sorted = [header(2), pair[0].1.clone(), pair[1].1.clone()].concat();
    DeviceList::decode(&sorted).unwrap();
    let reversed = [header(2), pair[1].1.clone(), pair[0].1.clone()].concat();
    let repeated = [header(2), pair[0].1.clone(), pair[0].1.clone()].concat();
    let trailing = [sorted.clone(), vec![0]].concat();
    let short = sorted[..sorted.len() - 1].to_vec();
    let wrong_tag = [
        b"gentle-remote/v1/devices-lisT".to_vec(),
        sorted[LIST_TAG.len()..].to_vec(),
    ]
    .concat();
    let huge_count = [header(u32::MAX), pair[0].1.clone()].concat();
    let mut bad_level = sorted.clone();
    bad_level[LIST_TAG.len() + 4 + 65] = 3;
    let mut bad_flag = sorted.clone();
    bad_flag[LIST_TAG.len() + 4 + 66] = 2;
    for (what, bytes) in [
        ("reversed", reversed),
        ("repeated", repeated),
        ("trailing", trailing),
        ("short", short),
        ("wrong tag", wrong_tag),
        ("huge count", huge_count),
        ("bad level", bad_level),
        ("bad flag", bad_flag),
    ] {
        assert!(DeviceList::decode(&bytes).is_err(), "{what}");
    }
}
