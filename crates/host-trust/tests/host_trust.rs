//! T15 tests: real chains built with `registry-writer` and the test-support `SoftwareSigner`,
//! real pins taken with `phone-pin` exactly as a phone does at pairing (the helper builds
//! already-confirmed pins: the operator confirms the head digest out of band, and the registry
//! key fingerprint the terminal prints is of the signing key, a different value from the
//! record digest the phone pins).

#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_signer::{Signer as _, SoftwareSigner};
use gentle_remote_host_trust::{
    PhoneCheckError, PhoneRefusal, StartCheck, StartError, check_phone_pin, check_phone_pin_fresh,
};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_phone_pin::Pin;
use gentle_remote_registry_writer::Loaded;
use gentle_remote_registry_writer::{
    Change, Device, DeviceList, LIST_TAG, RegistryWriter, fingerprint, load,
};
use std::path::{Path, PathBuf};

/// A fresh temp directory and a registry path in it; the registry file is `registry.bin`.
fn temp() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    (dir, path)
}

/// A paired device with a fresh software approval key.
fn device(label: &str) -> Device {
    let key = SoftwareSigner::generate().public_key();
    Device::new(
        TrustedDevice {
            device_key: registry_keys::device_key(&key),
            approval_key: ApprovalKey::from_sec1(&key).unwrap(),
            claimed_level: ClaimedSecurityLevel::StrongBox,
            label: DeviceLabel::new(label).unwrap(),
            attestation_verified: true,
        },
        vec![],
    )
    .unwrap()
}

/// A registry created by `signer` with one record per label (head counter = labels + 1),
/// loaded fully verified.
fn chain(path: &Path, signer: &SoftwareSigner, labels: &[&str]) -> Loaded {
    let mut w = RegistryWriter::create(path, signer, DeviceList::default())
        .unwrap()
        .0;
    for label in labels {
        w.apply(Change::Pair(device(label))).unwrap();
    }
    load(path).unwrap()
}

/// The pin a phone holds at `counter` of `loaded`, built as an already-confirmed pin. At
/// pairing the phone receives the full head record and pins its digest, counter and SE
/// public key only after the operator confirms the head digest out of band; the registry key
/// fingerprint the terminal prints (the start check's, of the signing key) is a different
/// value from the record digest, and that confirmation is assumed to have happened here.
fn pin_at(loaded: &Loaded, counter: u64) -> Pin {
    let rec = &loaded.records[usize::try_from(counter - 1).unwrap()];
    Pin::from_pairing(&rec.encode(), &rec.digest()).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Start check
// ---------------------------------------------------------------------------------------------

#[test]
fn start_ok_returns_the_verified_head_and_the_terminal_fingerprint() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["phone-a"]);
    let start = StartCheck::run(&path, &signer.public_key()).unwrap();
    assert_eq!(start.head, loaded.head);
    assert_eq!(start.head.counter(), 2);
    assert_eq!(start.head.digest(), loaded.head.digest());
    // The registry-writer fingerprint format: 16 groups of four lowercase hex characters.
    let groups: Vec<&str> = start.fingerprint.split(' ').collect();
    assert_eq!(groups.len(), 16, "fingerprint: {}", start.fingerprint);
    assert!(groups.iter().all(|g| {
        g.len() == 4
            && g.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }));
    assert_eq!(start.fingerprint, fingerprint(&signer.public_key()));
}

#[test]
fn start_missing_registry_fails_closed_with_the_repair_instructions() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let err = StartCheck::run(&path, &signer.public_key()).unwrap_err();
    assert!(matches!(err, StartError::Missing), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("unpaired"), "{msg}");
    assert!(msg.contains("passphrase"), "{msg}");
}

#[test]
fn start_refuses_a_damaged_file_and_a_broken_chain() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    chain(&path, &signer, &["a"]);
    let good = std::fs::read(&path).unwrap();
    let corrupt = |bytes: &[u8], what: &str| {
        std::fs::write(&path, bytes).unwrap();
        let err = StartCheck::run(&path, &signer.public_key()).unwrap_err();
        assert!(matches!(err, StartError::Corrupt(_)), "{what}: {err:?}");
    };
    // Garbage (bad magic).
    corrupt(b"not a registry at all", "garbage");
    // Truncated in the middle of the last record.
    corrupt(&good[..good.len() - 100], "truncated");
    // One flipped byte inside the first record: the chain no longer verifies.
    let mut flipped = good.clone();
    flipped[9 + 233 / 2] ^= 1;
    corrupt(&flipped, "flipped record byte");
}

#[test]
fn start_refuses_a_head_key_other_than_the_signer_key() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    chain(&path, &signer, &["a"]);
    let other = SoftwareSigner::generate();
    let err = StartCheck::run(&path, &other.public_key()).unwrap_err();
    assert!(matches!(err, StartError::SignerKeyMismatch), "{err:?}");
}

#[test]
fn start_refuses_a_tampered_device_list() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    const LABEL: &[u8] = b"label-of-one-phone";
    chain(&path, &signer, &[core::str::from_utf8(LABEL).unwrap()]);
    let good = std::fs::read(&path).unwrap();
    // The device list starts after the framing header (9 bytes) and the records (233 each).
    let chain_end = 9 + 2 * 233;
    let label_at = chain_end + LIST_TAG.len() + 4 + 65 + 1 + 1 + 2;
    assert_eq!(&good[label_at..label_at + LABEL.len()], LABEL);

    // A list that still decodes but no longer hashes to the head's devices digest: the
    // registry was edited after the last signed change.
    let mut edited = good.clone();
    edited[label_at] = b'm'; // 'l' -> 'm': still a valid label.
    std::fs::write(&path, &edited).unwrap();
    let err = StartCheck::run(&path, &signer.public_key()).unwrap_err();
    assert!(matches!(err, StartError::DeviceListMismatch), "{err:?}");

    // A list that no longer decodes is corrupt, refused the same fail-closed way.
    let mut broken = good.clone();
    broken[chain_end] ^= 1; // inside the device-list tag.
    std::fs::write(&path, &broken).unwrap();
    let err = StartCheck::run(&path, &signer.public_key()).unwrap_err();
    assert!(matches!(err, StartError::Corrupt(_)), "{err:?}");
}

/// Reading the registry fails with an I/O error: the message fails closed and names the
/// repair like every other variant, without key material.
#[cfg(unix)]
#[test]
fn start_io_error_fails_closed_with_the_repair_instructions() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, path) = temp();
    let signer = SoftwareSigner::generate();
    chain(&path, &signer, &["a"]);
    // Root reads mode 000 files: skip there (the established hardening.rs pattern).
    let probe = dir.path().join("probe");
    std::fs::write(&probe, b"x").unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&probe).is_ok() {
        eprintln!("SKIPPED: running as a user that ignores file modes");
        return;
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let err = StartCheck::run(&path, &signer.public_key()).unwrap_err();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        matches!(&err, StartError::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "{err:?}"
    );
    let msg = err.to_string();
    assert!(msg.contains("unpaired"), "{msg}");
    assert!(msg.contains("passphrase"), "{msg}");
    assert!(msg.contains("terminal confirmation"), "{msg}");
}

// ---------------------------------------------------------------------------------------------
// Phone-anchor check
// ---------------------------------------------------------------------------------------------

#[test]
fn phone_equal_to_the_head_is_accepted_with_no_catch_up() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["a", "b"]);
    let pin = pin_at(&loaded, 3);
    let ok = check_phone_pin(&loaded, &pin).unwrap();
    assert_eq!(ok.head, loaded.head);
    assert!(ok.records.is_empty());
}

#[test]
fn phone_behind_the_head_gets_the_catch_up_records_after_its_counter() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["a", "b", "c"]);
    let pin = pin_at(&loaded, 2);
    let ok = check_phone_pin(&loaded, &pin).unwrap();
    assert_eq!(ok.head, loaded.head);
    // The `host.info` `since_counter` bound is exclusive: counters strictly greater than 2.
    let counters: Vec<u64> = ok.records.iter().map(|r| r.counter).collect();
    assert_eq!(counters, [3, 4]);
    assert_eq!(ok.records[..], loaded.records[2..]);
}

#[test]
fn catch_up_is_taken_by_counter_not_by_slice_offset() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let mut loaded = chain(&path, &signer, &["a", "b", "c"]); // counters 1..=4
    // A hand-built `records` vector no loader can produce (the loader verifies contiguous
    // counters): a stale duplicate of counter 2 sitting after counter 3. The catch-up must
    // be taken by counter, like the pinned-record lookup, never serving a record at or
    // behind the pin.
    let stale = loaded.records[1].clone();
    loaded.records.insert(3, stale);
    let pin = pin_at(&loaded, 2);
    let ok = check_phone_pin(&loaded, &pin).unwrap();
    let counters: Vec<u64> = ok.records.iter().map(|r| r.counter).collect();
    assert_eq!(counters, [3, 4]);
}

#[test]
fn phone_ahead_of_the_local_head_is_a_rollback() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let mut w = RegistryWriter::create(&path, &signer, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(device("a"))).unwrap();
    w.apply(Change::Pair(device("b"))).unwrap();
    let older = std::fs::read(&path).unwrap(); // head 3
    w.apply(Change::Pair(device("c"))).unwrap();
    w.apply(Change::Pair(device("d"))).unwrap(); // head 5
    let loaded = load(&path).unwrap();
    let pin = pin_at(&loaded, 5); // this phone has seen head 5
    // The registry file is rolled back to head 3 (an older copy restored over it): only this
    // phone's pin can detect it (ADR-0017's accepted limit).
    std::fs::write(&path, &older).unwrap();
    let rolled_back = load(&path).unwrap();
    assert_eq!(rolled_back.head.counter(), 3);
    assert_eq!(
        check_phone_pin(&rolled_back, &pin).unwrap_err(),
        PhoneRefusal::PinAhead { pin: 5, head: 3 }
    );
}

#[test]
fn phone_same_counter_with_a_different_digest_is_a_fork() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let mut w = RegistryWriter::create(&path, &signer, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(device("a"))).unwrap(); // counter 2
    let fork_point = std::fs::read(&path).unwrap();
    w.apply(Change::Pair(device("b"))).unwrap(); // counter 3, fork F1
    let f1 = load(&path).unwrap();
    let pin = pin_at(&f1, 3); // pinned F1's head

    // From the same prefix, another legitimate-looking change: F2, a fork of F1.
    std::fs::write(&path, &fork_point).unwrap();
    let mut w2 = RegistryWriter::open(&path, &signer).unwrap();
    w2.apply(Change::Pair(device("c"))).unwrap(); // counter 3, fork F2
    let f2 = load(&path).unwrap();
    assert_eq!(f2.head.counter(), 3);
    assert_ne!(f2.records[2].digest(), f1.records[2].digest());
    assert_eq!(f2.records[2].key, pin.key, "the same key lineage");
    assert_eq!(
        check_phone_pin(&f2, &pin).unwrap_err(),
        PhoneRefusal::Fork { counter: 3 }
    );
}

#[test]
fn phone_from_a_rogue_re_setup_is_a_different_key_lineage() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["a"]); // the operator's registry, head 2
    let pin = pin_at(&loaded, 2);

    // A rogue re-setup on the same machine: a fresh key, a fresh chain reaching the pin's
    // counter; the phone's pin is the only witness that this is not the registry it paired
    // with (the host's own start check passes for the rogue chain and its rogue key).
    let (_dir2, path2) = temp();
    let rogue_signer = SoftwareSigner::generate();
    let rogue = chain(&path2, &rogue_signer, &["evil"]);
    assert_eq!(rogue.head.counter(), 2);
    assert_ne!(rogue.records[1].key, pin.key);
    assert_eq!(
        check_phone_pin(&rogue, &pin).unwrap_err(),
        PhoneRefusal::KeyLineage { counter: 2 }
    );
}

#[test]
fn phone_pinned_before_a_legitimate_rotation_is_accepted() {
    let (_dir, path) = temp();
    let old = SoftwareSigner::generate();
    let new = SoftwareSigner::generate();
    let mut w = RegistryWriter::create(&path, &old, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(device("a"))).unwrap(); // counter 2, key `old`
    let loaded = load(&path).unwrap();
    let pin = pin_at(&loaded, 2); // pinned before the rotation

    // A legitimate rotation: the old key signs record 3, which carries the new key, with a
    // proof of possession of the new key for that counter.
    let proof =
        gentle_remote_host_signer::prove_rotation(&new, &old.public_key(), w.next_counter())
            .unwrap();
    w.apply(Change::Rotate {
        new_key: new.public_key(),
        proof: Some(proof),
    })
    .unwrap(); // counter 3
    // The writer signs through one signer; after a rotation, reopen with the new key.
    let mut w = RegistryWriter::open(&path, &new).unwrap();
    w.apply(Change::Pair(device("b"))).unwrap(); // counter 4, signed by the new key
    let loaded = load(&path).unwrap();
    assert_eq!(loaded.head.counter(), 4);

    let ok = check_phone_pin(&loaded, &pin).unwrap();
    assert_eq!(ok.head, loaded.head);
    let counters: Vec<u64> = ok.records.iter().map(|r| r.counter).collect();
    assert_eq!(counters, [3, 4]);
    // The catch-up crosses the rotation: the head the phone reaches is on the new key.
    assert_ne!(ok.head.key(), &pin.key);
}

#[test]
fn phone_counter_naming_no_record_is_refused() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["a"]);
    // A pin is always taken at a head record, and head counters start at 1: a pin at
    // counter 0 names no record of any chain.
    let pin = Pin {
        counter: 0,
        digest: [0u8; 32],
        key: *loaded.head.key(),
    };
    assert_eq!(
        check_phone_pin(&loaded, &pin).unwrap_err(),
        PhoneRefusal::UnknownRecord { counter: 0 }
    );
}

// ---------------------------------------------------------------------------------------------
// Fresh per-connection entry point
// ---------------------------------------------------------------------------------------------

#[test]
fn phone_pin_fresh_catches_a_rollback_after_start() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let mut w = RegistryWriter::create(&path, &signer, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(device("a"))).unwrap();
    w.apply(Change::Pair(device("b"))).unwrap();
    let older = std::fs::read(&path).unwrap(); // head 3
    w.apply(Change::Pair(device("c"))).unwrap();
    w.apply(Change::Pair(device("d"))).unwrap(); // head 5
    // What the host loaded at start, before the rollback: a stale `Loaded` cannot see the
    // disk, so only a fresh load can catch what happened after start.
    let at_start = load(&path).unwrap();
    let pin = pin_at(&at_start, 5);

    // The registry file is rolled back after start: the stale start-time `Loaded` still
    // accepts the pin, and the fresh entry point refuses it.
    std::fs::write(&path, &older).unwrap();
    assert!(
        check_phone_pin(&at_start, &pin).is_ok(),
        "a stale start-time load cannot see the disk rollback"
    );
    let err = check_phone_pin_fresh(&path, &pin).unwrap_err();
    assert!(
        matches!(
            err,
            PhoneCheckError::Refused(PhoneRefusal::PinAhead { pin: 5, head: 3 })
        ),
        "{err:?}"
    );
}

#[test]
fn phone_pin_fresh_accepts_a_pin_equal_to_the_fresh_head() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["a", "b"]);
    let pin = pin_at(&loaded, 3);
    let ok = check_phone_pin_fresh(&path, &pin).unwrap();
    assert_eq!(ok.head, loaded.head);
    assert!(ok.records.is_empty());
}

#[test]
fn phone_pin_fresh_maps_load_failures_to_the_start_errors() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["a"]);
    let pin = pin_at(&loaded, 2);
    // A missing registry is fail closed exactly like at start.
    let absent = path.parent().unwrap().join("absent.bin");
    let err = check_phone_pin_fresh(&absent, &pin).unwrap_err();
    assert!(
        matches!(err, PhoneCheckError::Load(StartError::Missing)),
        "{err:?}"
    );
    // A corrupt registry too.
    std::fs::write(&path, b"garbage").unwrap();
    let err = check_phone_pin_fresh(&path, &pin).unwrap_err();
    assert!(
        matches!(err, PhoneCheckError::Load(StartError::Corrupt(_))),
        "{err:?}"
    );
    let msg = err.to_string();
    assert!(msg.contains("unpaired"), "{msg}");
    assert!(msg.contains("passphrase"), "{msg}");
}
