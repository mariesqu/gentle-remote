//! Regression probes from the independent T13 verification (ADR-0017 key file, KDF caps, blob
//! mode bits). Each test names the surviving mutant it kills.
//!
//! These use the weak test parameters, which exist only with `test-support`; the crate's own
//! tests always have it, through the self dev-dependency in `Cargo.toml`.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use gentle_remote_host_signer::{
    KdfParams, PassphrasePrompt, PassphraseSigner, SignError, Signer, check_kdf_params, write_blob,
};
use p256::ecdsa::SigningKey;
use std::collections::VecDeque;
use std::fs;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const GOOD: &str = "correct horse battery";
const HEADER_LEN: usize = 122;

#[derive(Clone, Default)]
struct Fake {
    answers: Arc<Mutex<VecDeque<String>>>,
    calls: Arc<Mutex<usize>>,
}
impl Fake {
    fn with(n: usize) -> Self {
        let f = Fake::default();
        for _ in 0..n {
            f.answers.lock().unwrap().push_back(GOOD.to_owned());
        }
        f
    }
    fn calls(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}
impl PassphrasePrompt for Fake {
    fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
        *self.calls.lock().unwrap() += 1;
        Ok(Zeroizing::new(
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("extra prompt"),
        ))
    }
}

fn fresh() -> (tempfile::TempDir, std::path::PathBuf, PassphraseSigner) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("signer.bin");
    let s =
        PassphraseSigner::create_with_params(&p, Box::new(Fake::with(2)), KdfParams::TEST).unwrap();
    (d, p, s)
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b.try_into().unwrap())
}

/// Argon2id key of the file's header and `pass`, derived independently of the crate.
fn kdf(b: &[u8], pass: &str) -> [u8; 32] {
    let params = Params::new(be32(&b[5..9]), be32(&b[9..13]), be32(&b[13..17]), Some(32)).unwrap();
    let mut k = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), &b[17..33], &mut k)
        .unwrap();
    k
}

/// Kills: Argon2id -> Argon2i in `derive_key`, and any AAD or layout drift.
#[test]
fn file_decrypts_independently_per_the_adr_0017_format() {
    let (_d, p, s) = fresh();
    let b = fs::read(&p).unwrap();
    let k = kdf(&b, GOOD);
    let c = XChaCha20Poly1305::new_from_slice(&k).unwrap();
    let nonce = XNonce::try_from(&b[33..57]).unwrap();
    let mut buf = b[HEADER_LEN..].to_vec();
    c.decrypt_in_place(&nonce, &b[..HEADER_LEN], &mut buf)
        .expect("AAD is every header byte");
    let key = SigningKey::from_slice(&buf).unwrap();
    assert_eq!(
        key.verifying_key().to_sec1_point(false).as_bytes(),
        &s.public_key()[..]
    );
    let mut no_aad = b[HEADER_LEN..].to_vec();
    assert!(c.decrypt_in_place(&nonce, &[], &mut no_aad).is_err());
}

/// Kills: salt or nonce not drawn from the OS RNG.
#[test]
fn salt_and_nonce_are_fresh_for_every_file() {
    let (_d1, p1, _s1) = fresh();
    let (_d2, p2, _s2) = fresh();
    let (a, b) = (fs::read(&p1).unwrap(), fs::read(&p2).unwrap());
    assert_ne!(a[17..33], b[17..33], "salt reused");
    assert_ne!(a[33..57], b[33..57], "nonce reused");
    assert!(a[17..57].iter().any(|&x| x != 0));
}

/// Kills: the pre-prompt public key check in `sign` removed.
#[test]
fn swapped_key_file_is_refused_before_any_prompt() {
    let (_d, p, _s) = fresh();
    let (_d2, p2, _s2) = fresh();
    let f = Fake::with(1);
    let s = PassphraseSigner::open(&p, Box::new(f.clone())).unwrap();
    write_blob(&p, &fs::read(&p2).unwrap()).unwrap();
    assert!(matches!(s.sign(b"m"), Err(SignError::KeyFileCorrupt)));
    assert_eq!(f.calls(), 0, "nothing is asked for a file that is not ours");
}

#[test]
fn public_v1_predicate_rejects_stronger_nondefault_cost() {
    let stronger = KdfParams {
        t: 4,
        ..KdfParams::DEFAULT
    };
    for allow_fixture in [false, true] {
        assert!(matches!(
            check_kdf_params(stronger, allow_fixture),
            Err(SignError::UnsupportedKdfParams)
        ));
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("host.key");
    let prompt = Fake::default();
    assert!(matches!(
        PassphraseSigner::create_with_params(&path, Box::new(prompt.clone()), stronger),
        Err(SignError::UnsupportedKdfParams)
    ));
    assert_eq!(prompt.calls(), 0);
    assert!(!path.exists());
}

#[test]
fn tampered_v1_cost_is_rejected_before_the_prompt_or_kdf() {
    let (_d, p, _) = fresh();
    let prompt = Fake::default();
    let signer = PassphraseSigner::open(&p, Box::new(prompt.clone())).unwrap();
    let mut bytes = fs::read(&p).unwrap();
    bytes[5..9].copy_from_slice(&(1024_u32 * 1024).to_be_bytes());
    bytes[9..13].copy_from_slice(&KdfParams::DEFAULT.t.to_be_bytes());
    write_blob(&p, &bytes).unwrap();
    assert!(matches!(
        signer.sign(b"m"),
        Err(SignError::UnsupportedKdfParams)
    ));
    assert!(matches!(
        PassphraseSigner::open(&p, Box::new(prompt.clone())),
        Err(SignError::UnsupportedKdfParams)
    ));
    assert_eq!(prompt.calls(), 0);
    assert_eq!(fs::read(&p).unwrap(), bytes);
}

/// Kills: the post-decryption scalar/public-key consistency check in `sign` removed.
#[test]
fn header_key_that_does_not_match_the_encrypted_scalar_never_signs() {
    let (_d, p, s) = fresh();
    let mut b = fs::read(&p).unwrap();
    let k = kdf(&b, GOOD);
    let c = XChaCha20Poly1305::new_from_slice(&k).unwrap();
    let nonce = XNonce::try_from(&b[33..57]).unwrap();
    let mut buf = vec![7u8; 32]; // another valid scalar, authenticated under the same header
    c.encrypt_in_place(&nonce, &b[..HEADER_LEN], &mut buf)
        .unwrap();
    b.truncate(HEADER_LEN);
    b.extend_from_slice(&buf);
    write_blob(&p, &b).unwrap();
    let opened = PassphraseSigner::open(&p, Box::new(Fake::with(1))).unwrap();
    assert_eq!(opened.public_key(), s.public_key());
    assert!(matches!(opened.sign(b"m"), Err(SignError::KeyFileCorrupt)));
}

#[test]
fn formerly_allowed_higher_costs_are_refused() {
    let ok = |m, t, p| check_kdf_params(KdfParams { m_kib: m, t, p }, false).is_ok();
    assert!(!ok(65536, 16, 16));
    assert!(!ok(1024 * 1024, 3, 1));
    assert!(!ok(65536, 17, 1));
    assert!(!ok(65536, 3, 17));
    assert!(!ok(1024 * 1024 + 1, 3, 1));
}

#[test]
fn fixture_cost_cannot_be_changed_even_with_opt_in() {
    assert!(
        check_kdf_params(
            KdfParams {
                m_kib: 15,
                t: 1,
                p: 2
            },
            true
        )
        .is_err()
    );
    assert!(
        check_kdf_params(
            KdfParams {
                m_kib: 16,
                t: 1,
                p: 2
            },
            true
        )
        .is_err()
    );
}

/// Kills: the mode mask `0o7777` narrowed to `0o777` in `open_and_read`.
#[cfg(unix)]
#[test]
fn setuid_bit_on_the_blob_is_refused() {
    use gentle_remote_host_signer::{BlobError, read_blob};
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("blob");
    write_blob(&p, b"x").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o4600)).unwrap();
    match read_blob(&p) {
        Err(BlobError::TooPermissive { mode }) => assert_eq!(mode, 0o4600),
        other => panic!("{other:?}"),
    }
}

/// The SEC1 prefix check is not a separate rule in the code: p256 only accepts a 65-byte point
/// that starts with 0x04. This pins that behavior at `open`, so the check stays removed safely.
#[test]
fn public_key_with_another_prefix_is_refused_at_open() {
    // 0x06 and 0x07 are the SEC1 hybrid encodings, also 65 bytes long.
    for prefix in [0x00u8, 0x02, 0x03, 0x05, 0x06, 0x07] {
        let (_d, p, _s) = fresh();
        let mut b = fs::read(&p).unwrap();
        b[57] = prefix;
        write_blob(&p, &b).unwrap();
        let r = PassphraseSigner::open(&p, Box::new(Fake::with(0)));
        assert!(
            matches!(r, Err(SignError::KeyFileCorrupt)),
            "prefix {prefix:#x}: {:?}",
            r.err()
        );
    }
}
