//! The passphrase-encrypted key file signer (ADR-0017).

use gentle_remote_host_signer::{
    BlobError, KdfParams, PassphrasePrompt, PassphraseSigner, SignError, Signer, write_blob,
};
use gentle_remote_registry::{Record, SIGNED_LEN, verify_chain};
use p256::ecdsa::{Signature, VerifyingKey};
use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const GOOD: &str = "correct horse battery";

/// Scripted answers; counts every call.
#[derive(Clone, Default)]
struct Fake {
    answers: Arc<Mutex<VecDeque<Result<String, SignError>>>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn with(answers: Vec<Result<&str, SignError>>) -> Self {
        let f = Fake::default();
        for a in answers {
            f.answers.lock().unwrap().push_back(a.map(str::to_owned));
        }
        f
    }
    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl PassphrasePrompt for Fake {
    fn passphrase(&mut self, purpose: &str) -> Result<Zeroizing<String>, SignError> {
        self.calls.lock().unwrap().push(purpose.to_owned());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected extra prompt")
            .map(Zeroizing::new)
    }
}

fn create(path: &Path, fake: &Fake) -> Result<PassphraseSigner, SignError> {
    PassphraseSigner::create_with_params(path, Box::new(fake.clone()), KdfParams::TEST)
}

fn fresh() -> (tempfile::TempDir, std::path::PathBuf, PassphraseSigner) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("host.key");
    let s = create(&p, &Fake::with(vec![Ok(GOOD), Ok(GOOD)])).unwrap();
    (d, p, s)
}

fn open(path: &Path, answers: Vec<Result<&str, SignError>>) -> (PassphraseSigner, Fake) {
    let f = Fake::with(answers);
    (
        PassphraseSigner::open(path, Box::new(f.clone())).unwrap(),
        f,
    )
}

// Offsets of the v1 file: magic 0..4, version 4, m 5..9, t 9..13, p 13..17, salt 17..33,
// nonce 33..57, public key 57..122, ciphertext 122..170.
const FILE_LEN: usize = 170;

fn flip(path: &Path, offset: usize) {
    let mut b = fs::read(path).unwrap();
    b[offset] ^= 0x01;
    fs::write(path, b).unwrap();
}

#[test]
fn round_trip_signature_is_accepted_by_the_registry() {
    let (_d, p, s) = fresh();
    let (s2, f) = open(&p, vec![Ok(GOOD)]);
    assert_eq!(s2.public_key(), s.public_key());
    let key = VerifyingKey::from_sec1_bytes(&s2.public_key()).unwrap();
    let mut rec = Record {
        counter: 1,
        prev: [0; 32],
        devices: [9; 32],
        key,
        signature: [0; 64],
    };
    let enc = rec.encode();
    rec.signature = s2.sign(&enc[..SIGNED_LEN]).unwrap();
    let head = verify_chain(&[rec]).expect("registry accepts the passphrase signature");
    assert_eq!(head.counter(), 1);
    assert_eq!(f.calls(), 1);
}

#[test]
fn signatures_are_low_s_and_ask_once_per_call() {
    let (_d, p, _s) = fresh();
    let (s, f) = open(&p, (0..8).map(|_| Ok(GOOD)).collect());
    for i in 0..8u8 {
        let raw = s.sign(&[i; 7]).unwrap();
        let sig = Signature::from_slice(&raw).unwrap();
        assert_eq!(sig.normalize_s(), sig);
    }
    assert_eq!(f.calls(), 8);
}

#[test]
fn file_has_the_documented_layout_and_is_not_plaintext() {
    let (_d, p, s) = fresh();
    let b = fs::read(&p).unwrap();
    assert_eq!(b.len(), FILE_LEN);
    assert_eq!(&b[..4], b"GRHK");
    assert_eq!(b[4], 1);
    assert_eq!(u32::from_be_bytes(b[5..9].try_into().unwrap()), 8);
    assert_eq!(u32::from_be_bytes(b[9..13].try_into().unwrap()), 1);
    assert_eq!(u32::from_be_bytes(b[13..17].try_into().unwrap()), 1);
    assert_eq!(&b[57..122], &s.public_key());
}

#[cfg(unix)]
#[test]
fn file_mode_is_0600() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, p, _s) = fresh();
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
        0o600
    );
}

#[test]
fn public_key_needs_no_passphrase() {
    let (_d, p, s) = fresh();
    let (s2, f) = open(&p, vec![]);
    assert_eq!(s2.public_key(), s.public_key());
    assert_eq!(f.calls(), 0);
}

#[test]
fn wrong_passphrase_does_not_sign() {
    let (_d, p, _s) = fresh();
    let (s, _f) = open(&p, vec![Ok("some other passphrase")]);
    assert!(matches!(s.sign(b"m"), Err(SignError::PresenceNotGiven)));
}

#[test]
fn cancel_at_sign_is_cancelled() {
    let (_d, p, _s) = fresh();
    let (s, _f) = open(&p, vec![Err(SignError::Cancelled)]);
    assert!(matches!(s.sign(b"m"), Err(SignError::Cancelled)));
}

#[test]
fn cancel_at_create_writes_no_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("host.key");
    let r = create(&p, &Fake::with(vec![Err(SignError::Cancelled)]));
    assert!(matches!(r, Err(SignError::Cancelled)));
    assert!(!p.exists());
}

#[test]
fn create_mismatch_writes_no_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("host.key");
    let f = Fake::with(vec![Ok(GOOD), Ok("correct horse battery!")]);
    assert!(matches!(create(&p, &f), Err(SignError::PassphraseMismatch)));
    assert_eq!(f.calls(), 2);
    assert!(!p.exists());
}

#[test]
fn create_short_passphrase_is_refused_and_eleven_chars_is_short() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("host.key");
    for short in ["", "short", "elevenchars"] {
        let f = Fake::with(vec![Ok(short), Ok(short)]);
        assert!(matches!(create(&p, &f), Err(SignError::PassphraseTooShort)));
        assert!(!p.exists());
    }
    // Twelve characters pass, counted as characters not bytes.
    assert!(
        create(
            &p,
            &Fake::with(vec![Ok("twelve chars"), Ok("twelve chars")])
        )
        .is_ok()
    );
    let q = d.path().join("multibyte.key");
    let mb = "ééééééééééé"; // eleven characters, twenty-two bytes
    let f = Fake::with(vec![Ok(mb), Ok(mb)]);
    assert!(matches!(create(&q, &f), Err(SignError::PassphraseTooShort)));
}

#[test]
fn create_never_overwrites_an_existing_key() {
    let (_d, p, s) = fresh();
    let before = fs::read(&p).unwrap();
    let r = create(&p, &Fake::with(vec![Ok(GOOD), Ok(GOOD)]));
    assert!(r.is_err());
    assert_eq!(fs::read(&p).unwrap(), before);
    let (s2, _) = open(&p, vec![]);
    assert_eq!(s2.public_key(), s.public_key());
}

/// Creates another file at `target` while it is being asked for the first passphrase: a file
/// that appears between the pre-check and the write.
struct CreatesTarget {
    target: std::path::PathBuf,
    inner: Fake,
}

impl PassphrasePrompt for CreatesTarget {
    fn passphrase(&mut self, purpose: &str) -> Result<Zeroizing<String>, SignError> {
        if !self.target.exists() {
            fs::write(&self.target, b"someone else's file").unwrap();
        }
        self.inner.passphrase(purpose)
    }
}

#[test]
fn create_does_not_replace_a_file_that_appears_while_prompting() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("host.key");
    let prompt = CreatesTarget {
        target: p.clone(),
        inner: Fake::with(vec![Ok(GOOD), Ok(GOOD)]),
    };
    let r = PassphraseSigner::create_with_params(&p, Box::new(prompt), KdfParams::TEST);
    assert!(
        matches!(r, Err(SignError::KeyFile(BlobError::AlreadyExists))),
        "{:?}",
        r.err()
    );
    assert_eq!(fs::read(&p).unwrap(), b"someone else's file");
    // No temp file is left behind.
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
}

#[test]
fn create_returns_an_existing_file_as_already_exists() {
    let (_d, p, _s) = fresh();
    let r = create(&p, &Fake::with(vec![]));
    assert!(
        matches!(r, Err(SignError::KeyFile(BlobError::AlreadyExists))),
        "{:?}",
        r.err()
    );
}

// Unix only: a path below a regular file fails with ENOTDIR there; Windows reports it as
// NotFound, so the premise does not hold.
#[cfg(unix)]
#[test]
fn create_returns_a_pre_check_error_other_than_not_found() {
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("plain");
    fs::write(&file, b"x").unwrap();
    // A path below a regular file: the lstat fails with "not a directory", which is not
    // "absent". It is returned before any prompt.
    let f = Fake::with(vec![]);
    let r = create(&file.join("host.key"), &f);
    assert!(matches!(r, Err(SignError::Io(_))), "{:?}", r.err());
    assert_eq!(f.calls(), 0);
}

/// The production path: ADR default Argon2id parameters (64 MiB, t = 3), no test parameters.
/// About a second of Argon2 per derivation in a release build, much more in debug, so it is
/// ignored by default: run it with `cargo test -p gentle-remote-host-signer -- --ignored`.
#[test]
#[ignore = "runs Argon2id at 64 MiB twice (create, sign), about 2.4 s in the debug profile"]
fn production_parameters_create_open_sign_and_verify() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("host.key");
    let created =
        PassphraseSigner::create(&p, Box::new(Fake::with(vec![Ok(GOOD), Ok(GOOD)]))).unwrap();
    let b = fs::read(&p).unwrap();
    assert_eq!(u32::from_be_bytes(b[5..9].try_into().unwrap()), 65536);
    assert_eq!(u32::from_be_bytes(b[9..13].try_into().unwrap()), 3);
    assert_eq!(u32::from_be_bytes(b[13..17].try_into().unwrap()), 1);
    let (s, f) = open(&p, vec![Ok(GOOD)]);
    assert_eq!(s.public_key(), created.public_key());
    let key = VerifyingKey::from_sec1_bytes(&s.public_key()).unwrap();
    let mut rec = Record {
        counter: 1,
        prev: [0; 32],
        devices: [3; 32],
        key,
        signature: [0; 64],
    };
    let enc = rec.encode();
    rec.signature = s.sign(&enc[..SIGNED_LEN]).unwrap();
    assert_eq!(verify_chain(&[rec]).unwrap().counter(), 1);
    assert_eq!(f.calls(), 1);
}

#[test]
fn tampered_ciphertext_never_signs() {
    for off in [122, 140, FILE_LEN - 1] {
        let (_d, p, _s) = fresh();
        flip(&p, off);
        let (s, _f) = open(&p, vec![Ok(GOOD)]);
        assert!(
            matches!(s.sign(b"m"), Err(SignError::PresenceNotGiven)),
            "offset {off}"
        );
    }
}

#[test]
fn tampered_header_never_signs() {
    // KDF parameters, salt and nonce are authenticated: any change fails.
    for off in [8, 12, 16, 17, 32, 33, 56] {
        let (_d, p, _s) = fresh();
        flip(&p, off);
        // Either refused at open (parameters out of range) or failing authentication.
        match PassphraseSigner::open(&p, Box::new(Fake::with(vec![Ok(GOOD)]))) {
            Err(e) => assert!(matches!(e, SignError::WeakKdfParams), "offset {off}: {e}"),
            Ok(s) => assert!(
                matches!(s.sign(b"m"), Err(SignError::PresenceNotGiven)),
                "offset {off} signed"
            ),
        }
    }
}

#[test]
fn tampered_magic_version_and_length_are_distinct_errors() {
    let (_d, p, _s) = fresh();
    let good = fs::read(&p).unwrap();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (
            {
                let mut b = good.clone();
                b[0] ^= 1;
                b
            },
            "magic",
        ),
        (good[..FILE_LEN - 1].to_vec(), "truncated"),
        (
            {
                let mut b = good.clone();
                b.push(0);
                b
            },
            "extended",
        ),
    ];
    for (bytes, what) in cases {
        fs::write(&p, bytes).unwrap();
        let r = PassphraseSigner::open(&p, Box::new(Fake::default()));
        assert!(matches!(r, Err(SignError::KeyFileCorrupt)), "{what}");
    }
    let mut b = good.clone();
    b[4] = 2;
    fs::write(&p, b).unwrap();
    let r = PassphraseSigner::open(&p, Box::new(Fake::default()));
    assert!(matches!(r, Err(SignError::UnsupportedVersion(2))));
}

#[test]
fn tampered_public_key_never_signs() {
    // Not a curve point: refused at open, no passphrase needed.
    let (_d, p, _s) = fresh();
    flip(&p, 70);
    let r = PassphraseSigner::open(&p, Box::new(Fake::default()));
    assert!(matches!(r, Err(SignError::KeyFileCorrupt)));

    // A valid but different public key (from another key file) is authenticated by the AAD.
    let (_d1, p1, _s1) = fresh();
    let (_d2, p2, s2) = fresh();
    let mut b = fs::read(&p1).unwrap();
    b[57..122].copy_from_slice(&s2.public_key());
    fs::write(&p1, b).unwrap();
    let (s, _f) = open(&p1, vec![Ok(GOOD)]);
    assert_eq!(s.public_key(), s2.public_key());
    assert!(matches!(s.sign(b"m"), Err(SignError::PresenceNotGiven)));
    drop(p2);
}

#[test]
fn file_swapped_after_open_is_refused() {
    let (_d, p, s) = fresh();
    let (_d2, p2, _s2) = fresh();
    let (s_open, _f) = open(&p, vec![Ok(GOOD)]);
    // Another valid key file (same passphrase) replaces the one that was opened.
    write_blob(&p, &fs::read(&p2).unwrap()).unwrap();
    assert!(matches!(s_open.sign(b"m"), Err(SignError::KeyFileCorrupt)));
    drop(s);
}

#[test]
fn missing_file_is_a_key_file_error() {
    let d = tempfile::tempdir().unwrap();
    let r = PassphraseSigner::open(&d.path().join("nope"), Box::new(Fake::default()));
    assert!(matches!(r, Err(SignError::KeyFile(_))));
}

#[test]
fn weak_parameters_are_refused_outside_test_mode() {
    use gentle_remote_host_signer::check_kdf_params;
    assert!(check_kdf_params(KdfParams::DEFAULT, false).is_ok());
    for weak in [
        KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        },
        KdfParams {
            m_kib: 65535,
            t: 3,
            p: 1,
        },
        KdfParams {
            m_kib: 65536,
            t: 2,
            p: 1,
        },
        KdfParams {
            m_kib: 65536,
            t: 3,
            p: 0,
        },
        KdfParams {
            m_kib: u32::MAX,
            t: 3,
            p: 1,
        },
        KdfParams {
            m_kib: 65536,
            t: u32::MAX,
            p: 1,
        },
        KdfParams {
            m_kib: 65536,
            t: 3,
            p: u32::MAX,
        },
    ] {
        assert!(
            matches!(check_kdf_params(weak, false), Err(SignError::WeakKdfParams)),
            "{weak:?}"
        );
    }
    // Test mode accepts cheap parameters but still refuses the absurd and the invalid.
    assert!(check_kdf_params(KdfParams::TEST, true).is_ok());
    assert!(
        check_kdf_params(
            KdfParams {
                m_kib: u32::MAX,
                t: 1,
                p: 1
            },
            true
        )
        .is_err()
    );
    assert!(
        check_kdf_params(
            KdfParams {
                m_kib: 8,
                t: 0,
                p: 1
            },
            true
        )
        .is_err()
    );
}

#[test]
fn default_parameters_are_the_adr_values() {
    assert_eq!(
        KdfParams::DEFAULT,
        KdfParams {
            m_kib: 65536,
            t: 3,
            p: 1
        }
    );
}
