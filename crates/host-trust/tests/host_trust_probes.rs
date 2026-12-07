//! Independent verifier probes for T15 (the host start checks and the phone-anchor pins).

#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_signer::{Signer as _, SoftwareSigner};
use gentle_remote_host_trust::{PhoneRefusal, StartCheck, StartError, check_phone_pin};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_phone_pin::{Checked, Head, Pin, Reply};
use gentle_remote_registry_writer::{Change, Device, DeviceList, Loaded, RegistryWriter, load};

use std::path::{Path, PathBuf};

fn temp() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    (dir, path)
}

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

fn chain(path: &Path, signer: &SoftwareSigner, labels: &[&str]) -> Loaded {
    let mut w = RegistryWriter::create(path, signer, DeviceList::default())
        .unwrap()
        .0;
    for label in labels {
        w.apply(Change::Pair(device(label))).unwrap();
    }
    load(path).unwrap()
}

fn pin_at(loaded: &Loaded, counter: u64) -> Pin {
    let rec = &loaded.records[usize::try_from(counter - 1).unwrap()];
    Pin::from_pairing(&rec.encode(), &rec.digest()).unwrap()
}

fn head_of(loaded: &Loaded) -> Head {
    let counter = loaded.head.counter();
    let digest = *loaded.head.digest();
    Head { counter, digest }
}

// ---------------------------------------------------------------------------------------------
// Rollback, fork, rogue re-setup
// ---------------------------------------------------------------------------------------------

/// A pin ahead of a rolled-back file (head 5 rolled back to head 3) is PinAhead.
#[test]
fn probe_rollback_detected_only_through_the_phone_pin() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let mut w = RegistryWriter::create(&path, &signer, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(device("a"))).unwrap();
    w.apply(Change::Pair(device("b"))).unwrap();
    let older = std::fs::read(&path).unwrap(); // head 3
    w.apply(Change::Pair(device("c"))).unwrap();
    w.apply(Change::Pair(device("d"))).unwrap();
    let loaded = load(&path).unwrap();
    let pin = pin_at(&loaded, 5);
    std::fs::write(&path, &older).unwrap();
    let rolled_back = load(&path).unwrap();
    assert_eq!(
        check_phone_pin(&rolled_back, &pin).unwrap_err(),
        PhoneRefusal::PinAhead { pin: 5, head: 3 }
    );
}

/// A pin at counter 1 (the earliest a pin can be) is accepted and gets everything after it.
#[test]
fn probe_pin_at_counter_one_is_accepted() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["a", "b", "c"]); // head 4
    let pin = pin_at(&loaded, 1);
    let ok = check_phone_pin(&loaded, &pin).unwrap();
    let counters: Vec<u64> = ok.records.iter().map(|r| r.counter).collect();
    assert_eq!(counters, [2, 3, 4]);
    // And phone-pin itself accepts the catch-up as a first page.
    let got = pin.check_first_page(
        Some(&loaded.records[0]),
        Reply::Page {
            head: head_of(&loaded),
            records: &ok.records,
        },
    );
    assert_eq!(got, Ok(Checked::Done(pin_at(&loaded, 4))));
}

/// A fork that shares the genesis record and key but diverges later is a Fork, not acceptance.
#[test]
fn probe_genesis_sharing_fork_is_refused() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let mut w = RegistryWriter::create(&path, &signer, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(device("a"))).unwrap(); // counter 2
    let fork_point = std::fs::read(&path).unwrap();
    w.apply(Change::Pair(device("b"))).unwrap(); // counter 3, fork A
    w.apply(Change::Pair(device("c"))).unwrap(); // counter 4, fork A
    let a = load(&path).unwrap();

    // Fork B from the same prefix (same genesis, same key), diverging at counter 3.
    std::fs::write(&path, &fork_point).unwrap();
    let mut wb = RegistryWriter::open(&path, &signer).unwrap();
    wb.apply(Change::Pair(device("x"))).unwrap(); // counter 3, fork B
    wb.apply(Change::Pair(device("y"))).unwrap(); // counter 4, fork B
    let b = load(&path).unwrap();
    assert_eq!(a.records[0], b.records[0], "shared genesis");
    assert_eq!(a.records[1], b.records[1], "shared counter 2");
    assert_ne!(a.records[2].digest(), b.records[2].digest());

    // A phone pinned on fork B at counters 3 and 4 is refused against fork A.
    assert_eq!(
        check_phone_pin(&a, &pin_at(&b, 3)).unwrap_err(),
        PhoneRefusal::Fork { counter: 3 }
    );
    assert_eq!(
        check_phone_pin(&a, &pin_at(&b, 4)).unwrap_err(),
        PhoneRefusal::Fork { counter: 4 }
    );
    // And the mirror image: a phone pinned on A is refused against B.
    assert_eq!(
        check_phone_pin(&b, &pin_at(&a, 3)).unwrap_err(),
        PhoneRefusal::Fork { counter: 3 }
    );
}

/// A lineage that shares the genesis and then rotates to a different key is KeyLineage.
#[test]
fn probe_divergent_rotation_is_a_key_lineage_refusal() {
    let (_dir, path) = temp();
    let s = SoftwareSigner::generate();
    let mut w = RegistryWriter::create(&path, &s, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(device("a"))).unwrap(); // counter 2, key s
    let prefix = std::fs::read(&path).unwrap();

    // Lineage A: rotate to k2 at counter 3, then a change at counter 4.
    let k2 = SoftwareSigner::generate();
    let proof =
        gentle_remote_host_signer::prove_rotation(&k2, &s.public_key(), w.next_counter()).unwrap();
    w.apply(Change::Rotate {
        new_key: k2.public_key(),
        proof: Some(proof),
    })
    .unwrap(); // counter 3
    let mut wa = RegistryWriter::open(&path, &k2).unwrap();
    wa.apply(Change::Pair(device("b"))).unwrap(); // counter 4
    let a = load(&path).unwrap();

    // Lineage B from the same prefix: rotate to kr at counter 3, then a change at counter 4.
    std::fs::write(&path, &prefix).unwrap();
    let kr = SoftwareSigner::generate();
    let mut wb = RegistryWriter::open(&path, &s).unwrap();
    let proof =
        gentle_remote_host_signer::prove_rotation(&kr, &s.public_key(), wb.next_counter()).unwrap();
    wb.apply(Change::Rotate {
        new_key: kr.public_key(),
        proof: Some(proof),
    })
    .unwrap(); // counter 3
    let mut wb2 = RegistryWriter::open(&path, &kr).unwrap();
    wb2.apply(Change::Pair(device("z"))).unwrap(); // counter 4
    let b = load(&path).unwrap();
    assert_eq!(a.records[1], b.records[1], "shared counter 2");
    assert_ne!(a.records[2].key, b.records[2].key, "divergent rotation");

    // Pins on lineage B are refused: at counter 3 the local key is k2 (KeyLineage), at
    // counter 4 the same (the digest check never even runs).
    assert_eq!(
        check_phone_pin(&a, &pin_at(&b, 3)).unwrap_err(),
        PhoneRefusal::KeyLineage { counter: 3 }
    );
    assert_eq!(
        check_phone_pin(&a, &pin_at(&b, 4)).unwrap_err(),
        PhoneRefusal::KeyLineage { counter: 4 }
    );
    // A pin still on the pre-rotation key s at counter 2 is accepted (legitimate rotation).
    let ok = check_phone_pin(&a, &pin_at(&a, 2)).unwrap();
    let counters: Vec<u64> = ok.records.iter().map(|r| r.counter).collect();
    assert_eq!(counters, [3, 4]);
}

/// The catch-up records phone-pin accepts, across a legitimate rotation.
#[test]
fn probe_catchup_after_rotation_is_accepted_by_phone_pin() {
    let (_dir, path) = temp();
    let old = SoftwareSigner::generate();
    let mut w = RegistryWriter::create(&path, &old, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(device("a"))).unwrap(); // counter 2
    let pin = pin_at(&load(&path).unwrap(), 2);
    let k2 = SoftwareSigner::generate();
    let proof = gentle_remote_host_signer::prove_rotation(&k2, &old.public_key(), w.next_counter())
        .unwrap();
    w.apply(Change::Rotate {
        new_key: k2.public_key(),
        proof: Some(proof),
    })
    .unwrap(); // counter 3
    let mut w2 = RegistryWriter::open(&path, &k2).unwrap();
    w2.apply(Change::Pair(device("b"))).unwrap(); // counter 4
    let loaded = load(&path).unwrap();

    let ok = check_phone_pin(&loaded, &pin).unwrap();
    assert_eq!(ok.head.counter(), 4);
    // The phone verifies the catch-up itself and lands on the head record's key.
    let got = pin.check_first_page(
        Some(&loaded.records[1]),
        Reply::Page {
            head: head_of(&loaded),
            records: &ok.records,
        },
    );
    match got {
        Ok(Checked::Done(p)) => {
            assert_eq!((p.counter, p.digest), (4, head_of(&loaded).digest));
            // The head is the last catch-up record, so its key is what the pin now holds.
            let head_record_key = ok.records.last().unwrap().key;
            assert_eq!(p.key, head_record_key);
            assert_ne!(p.key, pin.key);
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

/// A pin exactly at the head: accepted, nothing to catch up, and phone-pin agrees.
#[test]
fn probe_pin_at_the_head_boundary() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &[] as &[&str]); // genesis only: head 1
    // Genesis-only registry: the pin at counter 1 is the head.
    let pin = pin_at(&loaded, 1);
    let ok = check_phone_pin(&loaded, &pin).unwrap();
    assert!(ok.records.is_empty());
    assert_eq!(ok.head, loaded.head);
    let got = pin.check_first_page(
        Some(&loaded.records[0]),
        Reply::Page {
            head: head_of(&loaded),
            records: &[],
        },
    );
    assert_eq!(got, Ok(Checked::Done(pin)));
}

/// A malformed pin (zero digest, matching key and counter) is a Fork, never accepted.
#[test]
fn probe_zero_digest_pin_is_a_fork() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let loaded = chain(&path, &signer, &["a"]);
    let rec = &loaded.records[1];
    let pin = Pin {
        counter: 2,
        digest: [0u8; 32],
        key: rec.key,
    };
    assert_eq!(
        check_phone_pin(&loaded, &pin).unwrap_err(),
        PhoneRefusal::Fork { counter: 2 }
    );
}

// ---------------------------------------------------------------------------------------------
// Start check fail-closed and messages
// ---------------------------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn probe_start_refuses_a_symlink_to_a_good_registry() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.bin");
    let link = dir.path().join("registry.bin");
    let signer = SoftwareSigner::generate();
    chain(&real, &signer, &["a"]);
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let err = StartCheck::run(&link, &signer.public_key()).unwrap_err();
    assert!(matches!(err, StartError::Corrupt(_)), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("unpaired"), "{msg}");
    assert!(msg.contains("passphrase"), "{msg}");
}

#[cfg(unix)]
#[test]
fn probe_start_refuses_a_fifo_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let status = std::process::Command::new("mkfifo").arg(&path).status();
    match status {
        Ok(st) if st.success() => {}
        _ => {
            eprintln!("SKIPPED: mkfifo not available");
            return;
        }
    }
    let signer = SoftwareSigner::generate();
    let err = StartCheck::run(&path, &signer.public_key()).unwrap_err();
    assert!(matches!(err, StartError::Corrupt(_)), "{err:?}");
}

/// No error message carries key material; every fail-closed message names the repair.
#[test]
fn probe_error_messages_are_accurate_and_carry_no_key_material() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    chain(&path, &signer, &["a"]);
    let key_hex: String = signer
        .public_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let missing = StartCheck::run(
        &path.parent().unwrap().join("absent.bin"),
        &signer.public_key(),
    )
    .unwrap_err();
    assert!(matches!(missing, StartError::Missing), "{missing:?}");
    std::fs::write(&path, b"garbage").unwrap();
    let corrupt = StartCheck::run(&path, &signer.public_key()).unwrap_err();
    assert!(matches!(corrupt, StartError::Corrupt(_)), "{corrupt:?}");
    // A good registry at a fresh path before the key-mismatch case.
    let second = path.parent().unwrap().join("second.bin");
    chain(&second, &signer, &["a"]);
    let key_mismatch =
        StartCheck::run(&second, &SoftwareSigner::generate().public_key()).unwrap_err();
    assert!(
        matches!(key_mismatch, StartError::SignerKeyMismatch),
        "{key_mismatch:?}"
    );

    for (name, msg) in [
        ("Missing", missing.to_string()),
        ("Corrupt", corrupt.to_string()),
        ("SignerKeyMismatch", key_mismatch.to_string()),
    ] {
        assert!(
            !msg.contains(&key_hex[..32]),
            "{name} leaks key material: {msg}"
        );
        assert!(msg.contains("unpaired"), "{name}: {msg}");
        assert!(msg.contains("passphrase"), "{name}: {msg}");
        assert!(
            msg.contains("terminal confirmation"),
            "{name} must name terminal confirmation: {msg}"
        );
    }
}

/// The fingerprint matches registry-writer's format (Applied after a change), pairing's
/// ApprovalKey fingerprint of the same 65 bytes, and is 16 groups of four lowercase hex.
#[test]
fn probe_fingerprint_format_matches_writer_and_pairing() {
    let (_dir, path) = temp();
    let signer = SoftwareSigner::generate();
    let (mut w, applied) = RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
    w.apply(Change::Pair(device("a"))).unwrap();
    drop(w);
    let start = StartCheck::run(&path, &signer.public_key()).unwrap();
    // The writer prints the same fingerprint after each change (ADR-0017).
    assert_eq!(start.fingerprint, applied.fingerprint);
    // pairing's fingerprint of the same 65 bytes, via ApprovalKey (the terminal form).
    let ak = ApprovalKey::from_sec1(&signer.public_key()).unwrap();
    assert_eq!(start.fingerprint, ak.fingerprint().to_string());
    // 16 groups of four lowercase hex characters.
    let groups: Vec<&str> = start.fingerprint.split(' ').collect();
    assert_eq!(groups.len(), 16, "fingerprint: {}", start.fingerprint);
    assert!(groups.iter().all(|g| {
        g.len() == 4
            && g.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }));
}
