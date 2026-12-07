#![cfg(unix)]
//! Independent verifier probes (EPIC-3 T14): chain shape across every change kind, phone-pin
//! acceptance from genesis, rotation proof binding, refusals byte-identical with no prompt.

#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_signer::{
    SignError, Signer, SoftwareSigner, prove_rotation, rotation_challenge,
};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_phone_pin::{Checked, Head, Pin, Reply};
use gentle_remote_registry::{RECORD_LEN, Record, SIGNED_LEN};
use gentle_remote_registry_writer::{
    Change, Device, DeviceList, LIST_TAG, RegistryWriter, WriterError, fingerprint, load,
};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::path::Path;

#[test]
fn version_one_header_is_refused_without_rewriting_registry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let signer = SoftwareSigner::generate();
    RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
    let mut file = std::fs::read(&path).unwrap();
    assert_eq!(&file[..5], b"GRRG\x02");
    file[4] = 1;
    std::fs::write(&path, &file).unwrap();
    assert!(matches!(
        load(&path),
        Err(WriterError::Corrupt("unsupported version"))
    ));
    assert!(std::fs::read(&path).unwrap() == file);
}

struct Count {
    inner: SoftwareSigner,
    calls: Cell<usize>,
}
impl Count {
    fn new() -> Self {
        Self {
            inner: SoftwareSigner::generate(),
            calls: Cell::new(0),
        }
    }
}
impl Signer for Count {
    fn public_key(&self) -> [u8; 65] {
        self.inner.public_key()
    }
    fn sign(&self, m: &[u8]) -> Result<[u8; 64], SignError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.sign(m)
    }
}

fn dev(label: &str, names: &[&str], level: ClaimedSecurityLevel, att: bool) -> Device {
    Device::new(
        TrustedDevice {
            device_key: registry_keys::device_key(&SoftwareSigner::generate().public_key()),
            approval_key: ApprovalKey::from_sec1(&SoftwareSigner::generate().public_key()).unwrap(),
            claimed_level: level,
            label: DeviceLabel::new(label).unwrap(),
            attestation_verified: att,
        },
        names.iter().map(|s| s.to_string()).collect(),
    )
    .unwrap()
}

/// Hand-written encoding from the ADR text (independent of `DeviceList::encode`).
fn adr_encoding(devs: &[Device]) -> Vec<u8> {
    let mut v: Vec<&Device> = devs.iter().collect();
    v.sort_by_key(|d| <[u8; 32]>::from(Sha256::digest(d.device().approval_key.as_bytes())));
    let mut out = b"gentle-remote/v2/devices-list".to_vec();
    out.extend_from_slice(&(v.len() as u32).to_be_bytes());
    for d in v {
        let t = d.device();
        out.extend_from_slice(t.approval_key.as_bytes());
        out.push(match t.claimed_level {
            ClaimedSecurityLevel::TrustedEnvironment => 1,
            ClaimedSecurityLevel::StrongBox => 2,
        });
        out.push(t.attestation_verified as u8);
        let l = t.label.as_str().as_bytes();
        out.extend_from_slice(&(l.len() as u16).to_be_bytes());
        out.extend_from_slice(l);
        let mut names: Vec<&String> = d.allowlist().iter().collect();
        names.sort();
        out.extend_from_slice(&(names.len() as u16).to_be_bytes());
        for n in names {
            out.push(n.len() as u8);
            out.extend_from_slice(n.as_bytes());
        }
        out.extend_from_slice(t.device_key.as_bytes());
    }
    out
}

fn sec1(k: &VerifyingKey) -> [u8; 65] {
    k.to_sec1_point(false).as_bytes().try_into().unwrap()
}

/// Independent Q1 check of the stored file: counters 1..n, prev chain, record i>1 signed by
/// record i-1's key, record 1 self-signed, and the head devices digest = SHA-256(ADR bytes).
fn check_file(path: &Path, devs: &[Device]) -> Vec<Record> {
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(&bytes[..5], b"GRRG\x02");
    let n = u32::from_be_bytes(bytes[5..9].try_into().unwrap()) as usize;
    let recs: Vec<Record> = (0..n)
        .map(|i| Record::decode(&bytes[9 + i * RECORD_LEN..9 + (i + 1) * RECORD_LEN]).unwrap())
        .collect();
    let list = &bytes[9 + n * RECORD_LEN..];
    assert_eq!(
        list,
        adr_encoding(devs).as_slice(),
        "list bytes = ADR encoding"
    );
    assert_eq!(list[..LIST_TAG.len()], *LIST_TAG);
    for (i, r) in recs.iter().enumerate() {
        assert_eq!(r.counter, i as u64 + 1, "monotonic counter");
        let enc = r.encode();
        assert_eq!(enc.len(), 233);
        let prev = if i == 0 {
            [0; 32]
        } else {
            <[u8; 32]>::from(Sha256::digest(recs[i - 1].encode()))
        };
        assert_eq!(r.prev, prev);
        let signer = if i == 0 { r.key } else { recs[i - 1].key };
        let sig = Signature::from_slice(&r.signature).unwrap();
        assert_eq!(sig.normalize_s(), sig, "low-S");
        signer
            .verify(&enc[..SIGNED_LEN], &sig)
            .expect("signer rule");
    }
    let head = recs.last().unwrap();
    assert_eq!(
        head.devices,
        <[u8; 32]>::from(Sha256::digest(adr_encoding(devs)))
    );
    recs
}

#[test]
fn every_change_kind_follows_q1_the_signer_rule_and_a_phone_pinned_at_genesis_accepts_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let (a, b, c) = (Count::new(), Count::new(), Count::new());
    let d1 = dev(
        "one",
        &["zeta", "alpha.b"],
        ClaimedSecurityLevel::TrustedEnvironment,
        false,
    );
    let (mut w, g) =
        RegistryWriter::create(&path, &a, DeviceList::new(vec![d1.clone()]).unwrap()).unwrap();
    assert_eq!(g.fingerprint, fingerprint(&a.public_key()));
    let pin = Pin::from_pairing(&g.record.encode(), &g.record.digest()).unwrap();
    let mut devs = vec![d1.clone()];
    check_file(&path, &devs);

    let d2 = dev("two ü", &[], ClaimedSecurityLevel::StrongBox, true);
    w.apply(Change::Pair(d2.clone())).unwrap();
    devs.push(d2.clone());
    check_file(&path, &devs);

    w.apply(Change::SetAllowlist {
        key: d2.device().approval_key.clone(),
        allowlist: vec!["b".into(), "a-1".into()],
    })
    .unwrap();
    devs[1] = Device::new(d2.device().clone(), vec!["a-1".into(), "b".into()]).unwrap();
    check_file(&path, &devs);

    let p = prove_rotation(&b, &a.public_key(), w.next_counter()).unwrap();
    let r = w
        .apply(Change::Rotate {
            new_key: b.public_key(),
            proof: Some(p),
        })
        .unwrap();
    assert_eq!(r.fingerprint, fingerprint(&b.public_key()));
    assert_eq!(
        sec1(&r.record.key),
        b.public_key(),
        "rotation record carries the new key"
    );
    let recs = check_file(&path, &devs);
    // Signed by the OLD key.
    let last = recs.last().unwrap();
    let sig = Signature::from_slice(&last.signature).unwrap();
    VerifyingKey::from_sec1_bytes(&a.public_key())
        .unwrap()
        .verify(&last.encode()[..SIGNED_LEN], &sig)
        .unwrap();
    assert!(
        VerifyingKey::from_sec1_bytes(&b.public_key())
            .unwrap()
            .verify(&last.encode()[..SIGNED_LEN], &sig)
            .is_err()
    );
    // Old signer is now refused before any prompt, file byte-identical.
    let before = std::fs::read(&path).unwrap();
    let calls = a.calls.get();
    let e = w
        .apply(Change::Pair(dev(
            "x",
            &[],
            ClaimedSecurityLevel::StrongBox,
            true,
        )))
        .unwrap_err();
    assert!(matches!(e, WriterError::SignerMismatch), "{e:?}");
    assert_eq!(a.calls.get(), calls);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let e = RegistryWriter::open(&path, &a)
        .unwrap()
        .apply(Change::Revoke(d1.device().approval_key.clone()))
        .unwrap_err();
    assert!(matches!(e, WriterError::SignerMismatch), "{e:?}");
    assert_eq!(a.calls.get(), calls);

    let mut wb = RegistryWriter::open(&path, &b).unwrap();
    wb.apply(Change::Revoke(d1.device().approval_key.clone()))
        .unwrap();
    devs.remove(0);
    check_file(&path, &devs);
    let p = prove_rotation(&c, &b.public_key(), wb.next_counter()).unwrap();
    wb.apply(Change::Rotate {
        new_key: c.public_key(),
        proof: Some(p),
    })
    .unwrap();
    let recs = check_file(&path, &devs);
    assert_eq!(recs.len(), 6);

    // Phone pinned at genesis follows all of it in one page (include_pinned).
    let head = recs.last().unwrap();
    let reply = Reply::Page {
        head: Head {
            counter: head.counter,
            digest: head.digest(),
        },
        records: &recs[1..],
    };
    match pin.check_first_page(Some(&recs[0]), reply).unwrap() {
        Checked::Done(p) => {
            assert_eq!(p.counter, 6);
            assert_eq!(sec1(&p.key), c.public_key());
        }
        o => panic!("{o:?}"),
    }
    // And a phone pinned at every intermediate head follows too.
    for k in 0..recs.len() {
        let p = Pin::from_pairing(&recs[k].encode(), &recs[k].digest()).unwrap();
        let reply = Reply::Page {
            head: Head {
                counter: head.counter,
                digest: head.digest(),
            },
            records: &recs[k + 1..],
        };
        assert!(matches!(
            p.check_next_page(reply).unwrap(),
            Checked::Done(_)
        ));
    }
}

fn assert_refused_unchanged(
    path: &Path,
    s: &Count,
    w: &mut RegistryWriter<'_>,
    ch: Change,
    ok: fn(&WriterError) -> bool,
) {
    let before = std::fs::read(path).unwrap();
    let calls = s.calls.get();
    let head = w.head().clone();
    let e = w.apply(ch).unwrap_err();
    assert!(ok(&e), "{e:?}");
    assert_eq!(s.calls.get(), calls, "signer asked for a refused change");
    assert_eq!(std::fs::read(path).unwrap(), before, "file changed");
    assert_eq!(*w.head(), head);
    let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.contains(".tmp-")), "{names:?}");
}

#[test]
fn rotation_proof_is_bound_to_counter_old_key_new_key_and_low_s_and_refused_before_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let a = Count::new();
    let new = SoftwareSigner::generate();
    let other = SoftwareSigner::generate();
    let d = dev("a", &[], ClaimedSecurityLevel::StrongBox, true);
    let mut w = RegistryWriter::create(&path, &a, DeviceList::new(vec![d.clone()]).unwrap())
        .unwrap()
        .0;
    w.apply(Change::Pair(dev(
        "b",
        &[],
        ClaimedSecurityLevel::StrongBox,
        true,
    )))
    .unwrap();
    let n = w.next_counter();
    assert_eq!(n, 3);
    let bad = |e: &WriterError| matches!(e, WriterError::Rotation(_));
    for c in [n - 1, n + 1, 0, u64::MAX] {
        let p = prove_rotation(&new, &a.public_key(), c).unwrap();
        assert_refused_unchanged(
            &path,
            &a,
            &mut w,
            Change::Rotate {
                new_key: new.public_key(),
                proof: Some(p),
            },
            bad,
        );
    }
    // Proof naming another old key.
    let p = prove_rotation(&new, &other.public_key(), n).unwrap();
    assert_refused_unchanged(
        &path,
        &a,
        &mut w,
        Change::Rotate {
            new_key: new.public_key(),
            proof: Some(p),
        },
        bad,
    );
    // Proof by another key for `new`'s challenge.
    let p = other
        .sign(&rotation_challenge(&a.public_key(), &new.public_key(), n))
        .unwrap();
    assert_refused_unchanged(
        &path,
        &a,
        &mut w,
        Change::Rotate {
            new_key: new.public_key(),
            proof: Some(p),
        },
        bad,
    );
    // Proof by the old key (the current signer) over the new key's challenge.
    let p = a
        .inner
        .sign(&rotation_challenge(&a.public_key(), &new.public_key(), n))
        .unwrap();
    assert_refused_unchanged(
        &path,
        &a,
        &mut w,
        Change::Rotate {
            new_key: new.public_key(),
            proof: Some(p),
        },
        bad,
    );
    // High-S form of a valid proof.
    let p = prove_rotation(&new, &a.public_key(), n).unwrap();
    let sig = Signature::from_slice(&p).unwrap();
    let (r, s) = sig.split_scalars();
    let high = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    let hp: [u8; 64] = high.to_bytes().into();
    assert_ne!(hp, p);
    assert_refused_unchanged(
        &path,
        &a,
        &mut w,
        Change::Rotate {
            new_key: new.public_key(),
            proof: Some(hp),
        },
        bad,
    );
    // Not a curve point.
    let mut junk = [0u8; 65];
    junk[0] = 4;
    assert_refused_unchanged(
        &path,
        &a,
        &mut w,
        Change::Rotate {
            new_key: junk,
            proof: Some(p),
        },
        bad,
    );
    // Missing proof; same key.
    assert_refused_unchanged(
        &path,
        &a,
        &mut w,
        Change::Rotate {
            new_key: new.public_key(),
            proof: None,
        },
        |e| matches!(e, WriterError::MissingRotationProof),
    );
    let selfp = prove_rotation(&a.inner, &a.public_key(), n).unwrap();
    assert_refused_unchanged(
        &path,
        &a,
        &mut w,
        Change::Rotate {
            new_key: a.public_key(),
            proof: Some(selfp),
        },
        |e| matches!(e, WriterError::RotationToSameKey),
    );
    // Other refusals.
    assert_refused_unchanged(&path, &a, &mut w, Change::Pair(d.clone()), |e| {
        matches!(e, WriterError::DuplicateDevice)
    });
    let unknown = ApprovalKey::from_sec1(&other.public_key()).unwrap();
    assert_refused_unchanged(&path, &a, &mut w, Change::Revoke(unknown.clone()), |e| {
        matches!(e, WriterError::UnknownDevice)
    });
    assert_refused_unchanged(
        &path,
        &a,
        &mut w,
        Change::SetAllowlist {
            key: unknown,
            allowlist: vec![],
        },
        |e| matches!(e, WriterError::UnknownDevice),
    );
    for bad_list in [
        vec!["A".to_string()],
        vec!["".into()],
        vec!["a".into(), "a".into()],
        vec!["x".repeat(65)],
        vec!["é".into()],
        (0..257).map(|i| format!("n{i}")).collect(),
    ] {
        assert_refused_unchanged(
            &path,
            &a,
            &mut w,
            Change::SetAllowlist {
                key: d.device().approval_key.clone(),
                allowlist: bad_list,
            },
            |e| matches!(e, WriterError::BadList(_)),
        );
    }
    // Boundaries accepted: 256 names of 64 bytes.
    let max: Vec<String> = (0..256).map(|i| format!("{i:064}")).collect();
    w.apply(Change::SetAllowlist {
        key: d.device().approval_key.clone(),
        allowlist: max,
    })
    .unwrap();
    // And the valid proof still works afterwards for the new counter.
    let p = prove_rotation(&new, &a.public_key(), w.next_counter()).unwrap();
    w.apply(Change::Rotate {
        new_key: new.public_key(),
        proof: Some(p),
    })
    .unwrap();
    assert_eq!(load(&path).unwrap().head.counter(), 4);
}

#[test]
fn a_same_length_fork_is_a_rollback_before_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let alt = dir.path().join("alt.bin");
    let a = Count::new();
    let mut w = RegistryWriter::create(&path, &a, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(dev(
        "a",
        &[],
        ClaimedSecurityLevel::StrongBox,
        true,
    )))
    .unwrap();
    std::fs::copy(&path, &alt).unwrap();
    // Fork: same genesis, different second record (signed by the same key).
    let genesis_bytes = {
        let l = load(&path).unwrap();
        let mut b = b"GRRG\x02".to_vec();
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&l.records[0].encode());
        b.extend_from_slice(&DeviceList::default().encode());
        b
    };
    std::fs::write(&alt, &genesis_bytes).unwrap();
    let mut wf = RegistryWriter::open(&alt, &a).unwrap();
    wf.apply(Change::Pair(dev(
        "b",
        &[],
        ClaimedSecurityLevel::StrongBox,
        true,
    )))
    .unwrap();
    let fork = std::fs::read(&alt).unwrap();
    assert!(!fork.is_empty());
    std::fs::write(&path, &fork).unwrap();
    let calls = a.calls.get();
    let e = w
        .apply(Change::Pair(dev(
            "c",
            &[],
            ClaimedSecurityLevel::StrongBox,
            true,
        )))
        .unwrap_err();
    assert!(matches!(e, WriterError::Rollback), "{e:?}");
    assert_eq!(a.calls.get(), calls);
    assert_eq!(std::fs::read(&path).unwrap(), fork);
}

#[test]
fn create_never_replaces_a_dangling_symlink_or_directory_and_never_prompts() {
    let dir = tempfile::tempdir().unwrap();
    let a = Count::new();
    let link = dir.path().join("reg1");
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
    let e = RegistryWriter::create(&link, &a, DeviceList::default())
        .err()
        .unwrap();
    assert!(matches!(e, WriterError::AlreadyExists), "{e:?}");
    assert!(!dir.path().join("nowhere").exists());
    let d = dir.path().join("reg2");
    std::fs::create_dir(&d).unwrap();
    let e = RegistryWriter::create(&d, &a, DeviceList::default())
        .err()
        .unwrap();
    assert!(matches!(e, WriterError::AlreadyExists), "{e:?}");
    assert_eq!(a.calls.get(), 0);
}

#[test]
fn malformed_files_are_refused_without_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let a = Count::new();
    RegistryWriter::create(
        &path,
        &a,
        DeviceList::new(vec![dev(
            "a",
            &["x"],
            ClaimedSecurityLevel::StrongBox,
            true,
        )])
        .unwrap(),
    )
    .unwrap();
    let good = std::fs::read(&path).unwrap();
    let mut cases: Vec<Vec<u8>> = vec![vec![], good[..8].to_vec(), good[..good.len() - 1].to_vec()];
    let mut b = good.clone();
    b.push(0);
    cases.push(b);
    let mut b = good.clone();
    b[5..9].copy_from_slice(&0u32.to_be_bytes());
    cases.push(b);
    let mut b = good.clone();
    b[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
    cases.push(b);
    let mut b = good.clone();
    b[5..9].copy_from_slice(&2u32.to_be_bytes());
    cases.push(b);
    let le = 9 + RECORD_LEN + LIST_TAG.len();
    let mut b = good.clone();
    b[le..le + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    cases.push(b);
    let mut b = good.clone();
    b[le..le + 4].copy_from_slice(&0u32.to_be_bytes());
    cases.push(b);
    for (i, c) in cases.iter().enumerate() {
        std::fs::write(&path, c).unwrap();
        assert!(load(&path).is_err(), "case {i} accepted");
        assert!(RegistryWriter::open(&path, &a).is_err(), "case {i}");
    }
}

fn fixed_device(secret: u8, label: &str, names: Vec<String>) -> Device {
    let mut b = [0u8; 32];
    b[31] = secret;
    let key = SoftwareSigner::from_secret_bytes(&b).unwrap().public_key();
    Device::new(
        TrustedDevice {
            device_key: registry_keys::device_key(&key),
            approval_key: ApprovalKey::from_sec1(&key).unwrap(),
            claimed_level: ClaimedSecurityLevel::StrongBox,
            label: DeviceLabel::new(label).unwrap(),
            attestation_verified: true,
        },
        names,
    )
    .unwrap()
}

#[test]
fn entries_are_ordered_by_sha256_of_the_key_deterministically() {
    let devs: Vec<Device> = (1..=8).map(|i| fixed_device(i, "d", vec![])).collect();
    let list = DeviceList::new(devs.clone()).unwrap();
    assert_eq!(list.encode(), adr_encoding(&devs));
    // The order is not the raw key order for these keys (so this test separates the two).
    let mut raw: Vec<&Device> = devs.iter().collect();
    raw.sort_by_key(|d| *d.device().approval_key.as_bytes());
    let raw_order: Vec<_> = raw
        .iter()
        .map(|d| d.device().approval_key.clone())
        .collect();
    let enc_order: Vec<_> = list
        .devices()
        .iter()
        .map(|d| d.device().approval_key.clone())
        .collect();
    assert_ne!(raw_order, enc_order);
}

#[test]
fn a_file_of_exactly_the_read_limit_is_read_and_one_byte_more_is_too_large() {
    use gentle_remote_registry_writer::HARD_MAX_FILE_LEN;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    std::fs::write(&path, vec![0u8; HARD_MAX_FILE_LEN as usize]).unwrap();
    let e = load(&path).unwrap_err();
    assert!(matches!(e, WriterError::Corrupt(_)), "{e:?}");
    std::fs::write(&path, vec![0u8; HARD_MAX_FILE_LEN as usize + 1]).unwrap();
    assert!(matches!(load(&path).unwrap_err(), WriterError::TooLarge));
}

/// Devices whose file (one record) is exactly `extra` bytes over `MAX_FILE_LEN`.
fn list_at_cap(extra: usize) -> DeviceList {
    use gentle_remote_registry_writer::MAX_FILE_LEN;
    let full: Vec<String> = (0..256).map(|i| format!("{i:064}")).collect();
    let file = |l: &DeviceList| 9 + RECORD_LEN + l.encode().len();
    let target = MAX_FILE_LEN as usize + extra;
    let mut devs = Vec::new();
    let mut s = 0u32;
    let mut next = |names: Vec<String>, label: &str| {
        s += 1;
        let mut b = [0u8; 32];
        b[28..].copy_from_slice(&s.to_be_bytes());
        let key = SoftwareSigner::from_secret_bytes(&b).unwrap().public_key();
        Device::new(
            TrustedDevice {
                device_key: registry_keys::device_key(&key),
                approval_key: ApprovalKey::from_sec1(&key).unwrap(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new(label).unwrap(),
                attestation_verified: true,
            },
            names,
        )
        .unwrap()
    };
    loop {
        let mut probe = devs.clone();
        probe.push(next(full.clone(), "a"));
        if file(&DeviceList::new(probe.clone()).unwrap()) > target {
            break;
        }
        devs = probe;
    }
    // Fill the rest with one device: the base entry includes the 91-byte P-256 SPKI.
    let rest = target - file(&DeviceList::new(devs.clone()).unwrap()) - 163;
    let mut names: Vec<String> = Vec::new();
    let mut left = rest;
    let mut i = 0;
    while left > 0 {
        let len = (left - 1).min(64);
        assert!(len >= 1, "cannot hit the exact size");
        names.push(format!("{i:0len$}"));
        left -= len + 1;
        i += 1;
    }
    devs.push(next(names, "a"));
    let l = DeviceList::new(devs).unwrap();
    assert_eq!(file(&l), target);
    l
}

#[test]
fn create_accepts_a_file_of_exactly_the_cap_and_refuses_one_byte_more_before_signing() {
    let dir = tempfile::tempdir().unwrap();
    let a = Count::new();
    let over = list_at_cap(1);
    let p1 = dir.path().join("r1.bin");
    let e = RegistryWriter::create(&p1, &a, over).err().unwrap();
    assert!(matches!(e, WriterError::TooLarge), "{e:?}");
    assert_eq!(a.calls.get(), 0);
    assert!(!p1.exists());
    let p2 = dir.path().join("r2.bin");
    RegistryWriter::create(&p2, &a, list_at_cap(0)).unwrap();
    assert_eq!(a.calls.get(), 1);
}

#[test]
fn the_lock_file_is_created_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let a = Count::new();
    RegistryWriter::create(&path, &a, DeviceList::default()).unwrap();
    let m = std::fs::metadata(dir.path().join("registry.bin.lock")).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
}
