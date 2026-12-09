//! Enrolment store and its CLI: the records a signed mint request is checked against.
use std::{os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_issuer::{
    EnrolCache, EnrolStatus, IssuerError, KeyStore, MAX_ENROL_FILE_BYTES, MintRequest,
};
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
    ks.revoke(&keyid, 10).unwrap();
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
    ks.revoke(&keyid, 10).unwrap();
    let before = std::fs::read(enrol_path(&dir)).unwrap();
    ks.revoke(&keyid, 10).unwrap();
    assert_eq!(std::fs::read(enrol_path(&dir)).unwrap(), before);
    assert_eq!(invalid(ks.revoke("nope", 10)), "unknown keyid");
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
    ks.revoke(&keyid, 10).unwrap();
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
    ks.revoke(&keyid, 10).unwrap();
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
        "--host-id=-AAAAAAAAAAAAAAA",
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
        [
            keyid.as_str(),
            "active",
            "alice",
            "p1",
            "-",
            "-AAAAAAAAAAAAAAA"
        ]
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
        "BBBBBBBBBBBBBBBB",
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

#[test]
fn control_and_invisible_characters_are_refused_and_the_host_id_shape_is_enforced() {
    let (dir, ks) = store();
    for bad in [
        "a\tb",
        "a\nb",
        "a\rb",
        "a\u{7f}",
        "a\u{0}",
        "a\u{85}",
        "a\u{200b}b",
        "a\u{202e}b",
        "a\u{feff}",
    ] {
        invalid(ks.enrol(&pubkey(1), &who(bad), 1));
        invalid(ks.enrol(
            &pubkey(1),
            &MintRequest {
                prof: bad.into(),
                ..who("a")
            },
            1,
        ));
        invalid(ks.enrol(
            &pubkey(1),
            &MintRequest {
                org: Some(bad.into()),
                ..who("a")
            },
            1,
        ));
    }
    for bad in [
        "ABCDEFGHIJKLMNO",
        "ABCDEFGHIJKLMNOPQ",
        "ABCDEFGHIJKLMNO\n",
        "ABCDEFGHIJKLMN P",
        "ABCDEFGHIJKLMNO!",
        "ABCDEFGHIJKLMNOé",
        "ABCDEFGHIJKLMNO\u{200b}",
    ] {
        let r = MintRequest {
            relay_host_id: bad.into(),
            ..who("a")
        };
        invalid(ks.enrol(&pubkey(1), &r, 1));
    }
    assert!(!enrol_path(&dir).exists(), "nothing was written");
    let ok = MintRequest {
        org: Some("Org é 1".into()),
        relay_host_id: "-_Az09-_Az09-_Az".into(),
        ..who("ali ce@example.test")
    };
    ks.enrol(&pubkey(1), &ok, 1).unwrap();
}

#[test]
fn a_write_past_the_size_cap_is_refused_and_prune_recovers() {
    let (dir, ks) = store();
    let ks = ks.with_enrol_limit(2500);
    let mut keyids = Vec::new();
    let msg = loop {
        let seed = keyids.len() as u8 + 1;
        match ks.enrol(&pubkey(seed), &who("a"), 1) {
            Ok(k) => keyids.push(k),
            Err(IssuerError::EnrolFull(limit)) => break IssuerError::EnrolFull(limit).to_string(),
            Err(e) => panic!("{e:?}"),
        }
    };
    assert_eq!(
        msg,
        "enrolment file would exceed 2500 bytes; remove revoked records"
    );
    assert!(keyids.len() >= 2);
    let size = std::fs::metadata(enrol_path(&dir)).unwrap().len();
    assert!(size <= 2500, "{size}");
    assert_eq!(ks.list().unwrap().len(), keyids.len());
    for k in &keyids {
        ks.revoke(k, 5).unwrap();
    }
    assert_eq!(ks.prune(0, 6).unwrap(), keyids.len());
    assert!(ks.list().unwrap().is_empty());
    ks.enrol(&pubkey(200), &who("a"), 7).unwrap();
}

#[test]
fn prune_removes_old_revoked_records_only_and_a_pruned_key_never_comes_back() {
    let (dir, ks) = store();
    let a = ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    let b = ks.enrol(&pubkey(2), &who("a"), 1).unwrap();
    let live = ks.enrol(&pubkey(3), &who("a"), 1).unwrap();
    ks.revoke(&a, 100).unwrap();
    ks.revoke(&b, 1000).unwrap();
    let before = std::fs::read(enrol_path(&dir)).unwrap();
    assert_eq!(ks.prune(5000, 1100).unwrap(), 0, "too young");
    assert_eq!(std::fs::read(enrol_path(&dir)).unwrap(), before);
    assert_eq!(ks.prune(500, 1100).unwrap(), 1);
    let ids: Vec<_> = ks.list().unwrap().into_iter().map(|e| e.keyid).collect();
    assert_eq!(ids, [b.clone(), live.clone()]);
    assert_eq!(
        invalid(ks.enrol(&pubkey(1), &who("a"), 2)),
        "key is already enrolled"
    );
    assert_eq!(invalid(ks.revoke(&a, 2)), "unknown keyid");
    assert_eq!(ks.prune(0, 1100).unwrap(), 1);
    assert_eq!(ks.prune(0, 1100).unwrap(), 0);
    let left = ks.list().unwrap();
    assert_eq!((left.len(), left[0].keyid.as_str()), (1, live.as_str()));
    invalid(ks.enrol(&pubkey(2), &who("a"), 2));
}

#[test]
fn an_oversized_file_is_too_large_not_corrupt_and_is_never_served() {
    let (dir, ks) = store();
    ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    let path = enrol_path(&dir);
    let mut big = br#"{"version":1,"hosts":[]}"#.to_vec();
    big.resize(MAX_ENROL_FILE_BYTES as usize + 1, b' ');
    std::fs::write(&path, &big).unwrap();
    for r in [
        ks.list().map(drop),
        ks.enrolments(&EnrolCache::default()).map(drop),
    ] {
        let e = r.unwrap_err();
        assert!(matches!(e, IssuerError::EnrolTooLarge(..)), "{e:?}");
        assert!(e.to_string().contains("too large (over 1 MiB)"), "{e}");
    }
    big.truncate(MAX_ENROL_FILE_BYTES as usize);
    std::fs::write(&path, &big).unwrap();
    assert!(ks.list().unwrap().is_empty(), "exactly the cap is readable");
}

#[test]
fn a_file_that_turns_corrupt_after_a_good_read_is_an_error_every_time_never_stale_data() {
    let (dir, ks) = store();
    let cache = EnrolCache::default();
    ks.enrol(&pubkey(1), &who("a"), 1).unwrap();
    assert_eq!(ks.enrolments(&cache).unwrap().len(), 1);
    let path = enrol_path(&dir);
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, br#"{"version":3,"hosts":[]}"#).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            ks.enrolments(&cache),
            Err(IssuerError::Corrupt(_))
        ));
    }
    std::fs::write(&path, b"{").unwrap();
    assert!(matches!(
        ks.enrolments(&cache),
        Err(IssuerError::Corrupt(_))
    ));
    std::fs::write(&path, &good).unwrap();
    assert_eq!(
        ks.enrolments(&cache).unwrap().len(),
        1,
        "recovers when the file is valid again"
    );
}

#[test]
fn cli_prune_needs_exactly_one_selector_and_reports_the_count() {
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
    let out = run(&[
        "enrol",
        "--pubkey",
        &pubkey(1),
        "--sub",
        "a",
        "--prof",
        "p",
        "--host-id",
        "BBBBBBBBBBBBBBBB",
    ]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let keyid = stdout
        .trim()
        .strip_prefix("enrolled keyid=")
        .unwrap()
        .to_owned();
    run(&["revoke", "--keyid", &keyid]);
    assert_eq!(run(&["prune"]).status.code(), Some(2));
    assert_eq!(
        run(&["prune", "--all", "--older-than-days", "1"])
            .status
            .code(),
        Some(2)
    );
    let young = run(&["prune", "--older-than-days", "1"]);
    assert_eq!(String::from_utf8(young.stdout).unwrap().trim(), "pruned 0");
    let all = run(&["prune", "--all"]);
    assert_eq!(String::from_utf8(all.stdout).unwrap().trim(), "pruned 1");
    assert!(String::from_utf8(run(&["list"]).stdout).unwrap().is_empty());
}

const V1_FILE: &str = r#"{"version":1,"hosts":[{"keyid":"K","pubkey":"P","sub":"a","prof":"p","relay_host_id":"GutExPD1wgwE4-X9","status":"revoked","created":5}]}"#;

fn version_of(dir: &tempfile::TempDir) -> u64 {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(enrol_path(dir)).unwrap()).unwrap();
    v["version"].as_u64().unwrap()
}

fn write_private(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn a_version_1_file_reads_and_is_upgraded_to_version_2_on_the_next_change() {
    let (dir, ks) = store();
    write_private(&enrol_path(&dir), V1_FILE.as_bytes());
    let all = ks.list().unwrap();
    assert_eq!(
        (all.len(), all[0].revoked_at, all[0].status),
        (1, None, EnrolStatus::Revoked)
    );
    assert_eq!(ks.enrolments(&EnrolCache::default()).unwrap().len(), 1);
    assert_eq!(version_of(&dir), 1, "reading changes nothing");
    ks.enrol(&pubkey(1), &who("a"), 9).unwrap();
    assert_eq!(version_of(&dir), 2);
    assert_eq!(ks.list().unwrap().len(), 2);
    // Pruning the upgraded file keeps tombstones in a version 2 file.
    assert_eq!(ks.prune(0, 100).unwrap(), 1);
    assert_eq!(version_of(&dir), 2);
}

#[test]
fn a_version_3_file_is_refused_everywhere() {
    let (dir, ks) = store();
    write_private(&enrol_path(&dir), br#"{"version":3,"hosts":[]}"#);
    assert!(matches!(ks.list(), Err(IssuerError::Corrupt(_))));
    assert!(matches!(
        ks.enrolments(&EnrolCache::default()),
        Err(IssuerError::Corrupt(_))
    ));
    assert!(matches!(
        ks.enrol(&pubkey(1), &who("a"), 1),
        Err(IssuerError::Corrupt(_))
    ));
    assert!(matches!(ks.prune(0, 1), Err(IssuerError::Corrupt(_))));
}

#[test]
fn limit_messages_use_readable_units() {
    let mib = MAX_ENROL_FILE_BYTES;
    let full = |n: u64| IssuerError::EnrolFull(n).to_string();
    assert_eq!(
        full(mib),
        "enrolment file would exceed 1 MiB; remove revoked records"
    );
    assert_eq!(
        full(2 * mib),
        "enrolment file would exceed 2 MiB; remove revoked records"
    );
    assert_eq!(
        full(2500),
        "enrolment file would exceed 2500 bytes; remove revoked records"
    );
    assert_eq!(
        full(mib + 1),
        "enrolment file would exceed 1048577 bytes; remove revoked records"
    );
    assert_eq!(
        full(0),
        "enrolment file would exceed 0 bytes; remove revoked records"
    );
    let big = |n: u64| IssuerError::EnrolTooLarge("/x/key.json.enrol".into(), n).to_string();
    assert_eq!(
        big(mib),
        "enrolment file /x/key.json.enrol is too large (over 1 MiB); remove revoked records with `prune`"
    );
    assert_eq!(
        big(2500),
        "enrolment file /x/key.json.enrol is too large (over 2500 bytes); remove revoked records with `prune`"
    );
}

fn enrol_record(i: usize) -> String {
    format!(
        r#"{{"keyid":"k{i:06}","pubkey":"P","sub":"{}","prof":"p","relay_host_id":"GutExPD1wgwE4-X9","status":"active","created":1}}"#,
        "s".repeat(200)
    )
}

/// A valid file of the largest whole number of records that fits in `target` bytes.
fn filled_enrol_file(target: usize) -> Vec<u8> {
    let rec_len = enrol_record(0).len();
    let mut body = String::from(r#"{"version":2,"hosts":["#);
    let mut i = 0;
    while body.len() + rec_len + 3 <= target {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&enrol_record(i));
        i += 1;
    }
    body.push_str("]}");
    assert!(body.len() <= target);
    body.into_bytes()
}

#[test]
fn cli_enrol_on_a_full_file_exits_nonzero_with_the_message_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.json.enrol");
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_gentle-remote-issuer"))
            .env_clear()
            .arg("--key-file")
            .arg(dir.path().join("key.json"))
            .args(args)
            .output()
            .unwrap()
    };
    let full = filled_enrol_file(MAX_ENROL_FILE_BYTES as usize - enrol_record(0).len());
    write_private(&path, &full);
    let out = run(&[
        "enrol",
        "--pubkey",
        &pubkey(1),
        "--sub",
        "a",
        "--prof",
        "p",
        "--host-id",
        "BBBBBBBBBBBBBBBB",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "error: enrolment file would exceed 1 MiB; remove revoked records\n"
    );
    assert_eq!(std::fs::read(&path).unwrap(), full);
    // Over the cap the file is not read at all: list fails the same way, never as "corrupt".
    let mut over = filled_enrol_file(MAX_ENROL_FILE_BYTES as usize);
    over.resize(MAX_ENROL_FILE_BYTES as usize + 1, b' ');
    write_private(&path, &over);
    let out = run(&["list"]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("is too large (over 1 MiB)") && !err.contains("corrupt"),
        "{err}"
    );
}
