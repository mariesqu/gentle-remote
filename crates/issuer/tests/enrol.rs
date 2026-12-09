//! Enrolment store and its CLI: the records a signed mint request is checked against.
use std::{os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_issuer::{EnrolCache, EnrolStatus, IssuerError, KeyStore, MintRequest};
use p256::ecdsa::SigningKey;

fn pubkey(seed: u8) -> String {
    let key = SigningKey::from_slice(&[seed; 32]).unwrap();
    URL_SAFE_NO_PAD.encode(key.verifying_key().to_sec1_point(false).as_bytes())
}

fn who(sub: &str) -> MintRequest {
    MintRequest {
        sub: sub.into(),
        prof: "profile-1".into(),
        org: None,
        relay_host_id: "GutExPD1wgwE4-X9".into(),
    }
}

fn store() -> (tempfile::TempDir, KeyStore) {
    let dir = tempfile::tempdir().unwrap();
    let ks = KeyStore::new(dir.path().join("key.json"));
    (dir, ks)
}

fn enrol_path(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("key.json.enrol")
}

fn invalid(r: Result<impl std::fmt::Debug, IssuerError>) -> String {
    match r {
        Err(IssuerError::InvalidRequest(m)) => m.to_owned(),
        other => panic!("expected InvalidRequest, got {other:?}"),
    }
}

#[test]
fn enrol_list_revoke_round_trip_with_a_private_file_and_no_leftovers() {
    let (dir, ks) = store();
    assert!(ks.list().unwrap().is_empty(), "no file means no enrolments");
    let mut req = who("alice");
    req.org = Some("org-1".into());
    let keyid = ks.enrol(&pubkey(1), &req, 1_700_000_000).unwrap();
    let all = ks.list().unwrap();
    assert_eq!(all.len(), 1);
    let e = &all[0];
    assert_eq!(e.keyid, keyid);
    assert_eq!(e.pubkey, pubkey(1));
    assert_eq!((e.sub.as_str(), e.prof.as_str()), ("alice", "profile-1"));
    assert_eq!(e.org.as_deref(), Some("org-1"));
    assert_eq!(e.relay_host_id, "GutExPD1wgwE4-X9");
    assert_eq!((e.status, e.created), (EnrolStatus::Active, 1_700_000_000));
    assert_eq!(
        std::fs::metadata(enrol_path(&dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    ks.revoke(&keyid).unwrap();
    assert_eq!(ks.list().unwrap()[0].status, EnrolStatus::Revoked);
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        names.iter().all(|n| !n.contains(".tmp-")),
        "left over: {names:?}"
    );
}

#[test]
fn revoke_is_idempotent_and_an_unknown_keyid_changes_nothing() {
    let (dir, ks) = store();
    let keyid = ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    ks.revoke(&keyid).unwrap();
    let before = std::fs::read(enrol_path(&dir)).unwrap();
    ks.revoke(&keyid).unwrap();
    assert_eq!(std::fs::read(enrol_path(&dir)).unwrap(), before);
    assert_eq!(invalid(ks.revoke("nope")), "unknown keyid");
    assert_eq!(std::fs::read(enrol_path(&dir)).unwrap(), before);
}

#[test]
fn a_key_cannot_be_enrolled_twice_not_even_after_revocation() {
    let (dir, ks) = store();
    let keyid = ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    let before = std::fs::read(enrol_path(&dir)).unwrap();
    assert_eq!(
        invalid(ks.enrol(&pubkey(1), &who("b"), 2)),
        "key is already enrolled"
    );
    assert_eq!(std::fs::read(enrol_path(&dir)).unwrap(), before);
    ks.revoke(&keyid).unwrap();
    let revoked = std::fs::read(enrol_path(&dir)).unwrap();
    invalid(ks.enrol(&pubkey(1), &who("a"), 3));
    assert_eq!(std::fs::read(enrol_path(&dir)).unwrap(), revoked);
}

#[test]
fn overlapping_active_keys_for_one_host_are_allowed_for_rotation() {
    let (_dir, ks) = store();
    ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    ks.enrol(&pubkey(2), &who("a"), 2).unwrap();
    assert_eq!(ks.list().unwrap().len(), 2);
}

#[test]
fn bad_input_is_refused_and_leaves_the_store_unchanged() {
    let (dir, ks) = store();
    ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    let before = std::fs::read(enrol_path(&dir)).unwrap();
    let key = SigningKey::from_slice(&[3; 32]).unwrap();
    let compressed = URL_SAFE_NO_PAD.encode(key.verifying_key().to_sec1_point(true).as_bytes());
    let mut off_curve = vec![4u8];
    off_curve.extend([1u8; 64]);
    for bad in [
        String::new(),
        "!!!".into(),
        compressed,
        URL_SAFE_NO_PAD.encode(&off_curve),
    ] {
        invalid(ks.enrol(&bad, &who("b"), 2));
    }
    for req in [
        who(""),
        who(&"x".repeat(257)),
        MintRequest {
            prof: String::new(),
            ..who("b")
        },
        MintRequest {
            relay_host_id: String::new(),
            ..who("b")
        },
        MintRequest {
            org: Some(String::new()),
            ..who("b")
        },
    ] {
        invalid(ks.enrol(&pubkey(2), &req, 2));
    }
    assert_eq!(std::fs::read(enrol_path(&dir)).unwrap(), before);
}

#[test]
fn a_loose_or_symlinked_enrolment_file_is_refused() {
    let (dir, ks) = store();
    ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    let path = enrol_path(&dir);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        ks.list(),
        Err(IssuerError::InsecurePermissions { .. })
    ));
    assert!(ks.enrolments(&EnrolCache::default()).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let moved = dir.path().join("real");
    std::fs::rename(&path, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &path).unwrap();
    assert!(ks.list().is_err());
}

#[test]
fn a_corrupt_file_is_an_error_not_an_empty_list() {
    let (dir, ks) = store();
    ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    std::fs::write(enrol_path(&dir), b"{").unwrap();
    assert!(matches!(ks.list(), Err(IssuerError::Corrupt(_))));
}

#[test]
fn the_cache_serves_one_parse_until_the_file_changes_then_follows_revoke() {
    let (_dir, ks) = store();
    let cache = EnrolCache::default();
    assert!(ks.enrolments(&cache).unwrap().is_empty());
    let keyid = ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    let first = ks.enrolments(&cache).unwrap();
    assert_eq!(first.len(), 1);
    assert!(Arc::ptr_eq(&first, &ks.enrolments(&cache).unwrap()));
    ks.revoke(&keyid).unwrap();
    let after = ks.enrolments(&cache).unwrap();
    assert_eq!(after[0].status, EnrolStatus::Revoked);
}

#[test]
fn concurrent_enrolments_all_land() {
    let (_dir, ks) = store();
    std::thread::scope(|s| {
        for seed in 1..=6u8 {
            let ks = ks.clone();
            s.spawn(move || ks.enrol(&pubkey(seed), &who("a"), 1).unwrap());
        }
    });
    assert_eq!(ks.list().unwrap().len(), 6);
}

#[test]
fn cli_enrol_list_revoke_and_list_never_prints_a_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_gentle-remote-issuer"))
            .env_clear()
            .arg("--key-file")
            .arg(dir.path().join("key.json"))
            .args(args)
            .output()
            .unwrap()
    };
    let pk = pubkey(1);
    let out = run(&[
        "enrol",
        "--pubkey",
        &pk,
        "--sub",
        "alice",
        "--prof",
        "p1",
        "--host-id=-hostid",
    ]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let keyid = stdout
        .trim()
        .strip_prefix("enrolled keyid=")
        .unwrap()
        .to_owned();
    let text = String::from_utf8(run(&["list"]).stdout).unwrap();
    assert!(!text.contains(&pk));
    assert_eq!(
        text.trim().split('\t').collect::<Vec<_>>()[..6],
        [keyid.as_str(), "active", "alice", "p1", "-", "-hostid"]
    );
    let dup = run(&[
        "enrol",
        "--pubkey",
        &pk,
        "--sub",
        "x",
        "--prof",
        "p1",
        "--host-id",
        "h",
    ]);
    assert_eq!(dup.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&dup.stderr).contains("already enrolled"));
    let rev = run(&["revoke", "--keyid", &keyid]);
    assert_eq!(
        String::from_utf8(rev.stdout).unwrap().trim(),
        format!("revoked keyid={keyid}")
    );
    assert!(
        String::from_utf8(run(&["list"]).stdout)
            .unwrap()
            .contains("\trevoked\t")
    );
    assert_eq!(run(&["revoke", "--keyid", "nope"]).status.code(), Some(1));
}
