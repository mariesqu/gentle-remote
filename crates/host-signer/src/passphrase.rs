//! The passphrase-encrypted host signing key (ADR-0017): the default registry signer.
//!
//! # File format v1
//!
//! ```text
//! magic "GRHK" (4) | version u8 = 1 | m_kib u32 BE | t u32 BE | p u32 BE
//! | salt (16) | nonce (24) | public key (65, SEC1 uncompressed) | ciphertext (32 + 16 tag)
//! ```
//!
//! The 32-byte P-256 scalar is encrypted with XChaCha20-Poly1305 under a key derived from the
//! passphrase with Argon2id (the parameters in the header). The AEAD associated data is every
//! byte before the ciphertext, so the parameters, salt, nonce and public key are authenticated.
//! The file is stored through [`write_blob`](crate::write_blob) / [`read_blob`](crate::read_blob).
//!
//! # Prompt design
//!
//! `PassphraseSigner` owns its [`PassphrasePrompt`] (behind a mutex) instead of `Signer::sign`
//! taking one. The `Signer` trait stays backend-neutral (a hardware backend has no passphrase),
//! the registry writer and `prove_rotation` keep their signatures, and the prompt is chosen once
//! where the signer is built, on the local terminal, never from the phone-facing channel.
//!
//! # Limits
//!
//! A wrong passphrase and a modified ciphertext, salt, nonce, parameter or public key (that is
//! still a curve point) are indistinguishable: both fail authentication and report
//! `PresenceNotGiven`. Distinct errors exist only for what is checkable without the key
//! (magic, version, length, a public key that is not a curve point, parameters out of range).
//! `rpassword` 7.5.5 moves its buffer out of the reader (`into_inner`), so the `Zeroizing<String>`
//! wraps and wipes the final allocation. Not wiped, and not under our control: the intermediate
//! buffers left behind when the string grows while the owner types (rtoolbox `SafeString`), and
//! the copy made by a Ctrl-W (delete word). An end of input while reading returns `Ok` with the
//! partial passphrase typed so far. At signing it fails authentication. At creation it is
//! refused as too short, or, if it already meets the minimum length, by the confirmation prompt,
//! which must match it exactly.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::blob::{BlobError, read_blob, sync_dir, write_blob_new_with};
use crate::signer::{MIN_PASSPHRASE_CHARS, SignError, Signer};

const MAGIC: &[u8; 4] = b"GRHK";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const PUB_LEN: usize = 65;
/// Bytes before the ciphertext: the AEAD associated data.
const HEADER_LEN: usize = 4 + 1 + 12 + SALT_LEN + NONCE_LEN + PUB_LEN;
const CT_LEN: usize = 32 + 16;
const FILE_LEN: usize = HEADER_LEN + CT_LEN;

/// Sanity caps on the parameters of a file we are asked to open (a corrupt or hostile file must
/// not make us allocate gigabytes). 1 GiB, 16 passes, 16 lanes.
const MAX_M_KIB: u32 = 1024 * 1024;
const MAX_T: u32 = 16;
const MAX_P: u32 = 16;

/// Where a passphrase comes from. Implementations read from the local owner only.
pub trait PassphrasePrompt {
    /// Ask for a passphrase. `purpose` says why, for the owner to read. Return
    /// `SignError::Cancelled` if the owner declines.
    fn passphrase(&mut self, purpose: &str) -> Result<Zeroizing<String>, SignError>;
}

/// The production prompt: reads the passphrase from the local terminal without echo.
///
/// It reads the controlling terminal, so it cannot be fed from the phone-facing channel, and it
/// is never constructed by library code: the host binary passes it in.
///
/// **Untested:** reading the terminal needs a TTY, which no automated test here has, so
/// `passphrase` itself is covered only by the attended run (EPIC-3 T24). The error mapping it
/// uses is unit-tested.
///
/// Memory: the returned `Zeroizing<String>` wipes the final allocation (`rpassword` moves its
/// buffer out). The intermediate buffers left when the string grows while typing, and the copy
/// made by Ctrl-W, are not wiped. An end of input mid-line returns `Ok` with the partial
/// passphrase, which is harmless: too short at creation, fails authentication at signing.
#[derive(Debug, Default, Clone, Copy)]
pub struct TerminalPrompt;

impl PassphrasePrompt for TerminalPrompt {
    fn passphrase(&mut self, purpose: &str) -> Result<Zeroizing<String>, SignError> {
        rpassword::prompt_password(format!("Passphrase to {purpose}: "))
            .map(Zeroizing::new)
            .map_err(map_prompt_error)
    }
}

/// End of input and an interrupt at the prompt are the owner declining; anything else is I/O.
/// Split out of `TerminalPrompt` so it is unit-tested without a terminal.
///
/// Not every end of input reaches here: when the input stream ends while reading, `rpassword`
/// 7.5.5 returns `Ok` with the partial (possibly empty) passphrase, which is harmless: too
/// short at creation, fails authentication at signing. `UnexpectedEof` arises from Ctrl-D on an
/// empty line.
fn map_prompt_error(e: std::io::Error) -> SignError {
    if matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::Interrupted) {
        SignError::Cancelled
    } else {
        SignError::Io(e)
    }
}

/// Argon2id cost parameters, stored in the key file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    /// Version 1 production cost: m = 64 MiB, t = 3, p = 1.
    pub const DEFAULT: KdfParams = KdfParams {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };

    /// Cheap parameters so unattended tests run fast. Never usable in a release build: the
    /// `test-support` feature is refused there, and production `open` refuses such files.
    #[cfg(feature = "test-support")]
    pub const TEST: KdfParams = KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    };
}

/// Check KDF parameters. Always refuses values Argon2 rejects or that exceed the sanity caps;
/// unless `allow_weak` (test builds), also refuses anything below [`KdfParams::DEFAULT`].
pub fn check_kdf_params(params: KdfParams, allow_weak: bool) -> Result<(), SignError> {
    let KdfParams { m_kib, t, p } = params;
    if p == 0 || t == 0 || p > MAX_P || t > MAX_T || m_kib > MAX_M_KIB {
        return Err(SignError::WeakKdfParams);
    }
    if m_kib < p.saturating_mul(8) {
        return Err(SignError::WeakKdfParams);
    }
    let d = KdfParams::DEFAULT;
    // Known equivalent mutant: `p < d.p` can never differ from the original, because `p >= 1`
    // is already enforced above and `d.p` is 1.
    if !allow_weak && (m_kib < d.m_kib || t < d.t || p < d.p) {
        return Err(SignError::WeakKdfParams);
    }
    Ok(())
}

/// Whether this build accepts files below the ADR minimum. Every production entry point
/// (`open`, `sign`) passes this value, never a literal.
///
/// Residual: every test build enables `test-support`, so the production value (`false`) is
/// exercised only in non-test-support builds; tests pin the rule structurally instead
/// (`allow_weak_is_exactly_the_test_support_feature`, `open_inner` with `false`).
pub(crate) const ALLOW_WEAK: bool = cfg!(feature = "test-support");

// Header values are unauthenticated until after the KDF. Changing the production cost
// requires a new file version, not arbitrary parameters in this one.
fn check_v1_cost(params: KdfParams, allow_weak: bool) -> Result<(), SignError> {
    if params == KdfParams::DEFAULT {
        return Ok(());
    }
    #[cfg(feature = "test-support")]
    if allow_weak && params == KdfParams::TEST {
        return Ok(());
    }
    let _ = allow_weak;
    Err(SignError::WeakKdfParams)
}

fn derive_key(
    passphrase: &str,
    params: KdfParams,
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, SignError> {
    let argon_params = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| SignError::WeakKdfParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| SignError::Internal("key derivation failed"))?;
    Ok(key)
}

fn cipher(key: &Zeroizing<[u8; 32]>) -> Result<XChaCha20Poly1305, SignError> {
    XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| SignError::Malformed)
}

fn xnonce(nonce: &[u8]) -> Result<XNonce, SignError> {
    XNonce::try_from(nonce).map_err(|_| SignError::Malformed)
}

/// A parsed key file; borrows the bytes.
struct Parsed<'a> {
    params: KdfParams,
    salt: &'a [u8],
    nonce: &'a [u8],
    public_key: [u8; PUB_LEN],
    aad: &'a [u8],
    ciphertext: &'a [u8],
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Structural checks only; needs no passphrase.
fn parse(bytes: &[u8], allow_weak: bool) -> Result<Parsed<'_>, SignError> {
    if bytes.len() < 5 || &bytes[..4] != MAGIC {
        return Err(SignError::KeyFileCorrupt);
    }
    if bytes[4] != VERSION {
        return Err(SignError::UnsupportedVersion(bytes[4]));
    }
    if bytes.len() != FILE_LEN {
        return Err(SignError::KeyFileCorrupt);
    }
    let params = KdfParams {
        m_kib: be32(&bytes[5..9]),
        t: be32(&bytes[9..13]),
        p: be32(&bytes[13..17]),
    };
    check_v1_cost(params, allow_weak)?;
    let public_key: [u8; PUB_LEN] = bytes[57..57 + PUB_LEN]
        .try_into()
        .map_err(|_| SignError::KeyFileCorrupt)?;
    // No separate 0x04 prefix check: `from_sec1_bytes` on 65 bytes accepts only an uncompressed
    // point, so one would be redundant (pinned by `public_key_with_another_prefix_is_refused_at_open`).
    if VerifyingKey::from_sec1_bytes(&public_key).is_err() {
        return Err(SignError::KeyFileCorrupt);
    }
    Ok(Parsed {
        params,
        salt: &bytes[17..17 + SALT_LEN],
        nonce: &bytes[33..33 + NONCE_LEN],
        public_key,
        aad: &bytes[..HEADER_LEN],
        ciphertext: &bytes[HEADER_LEN..],
    })
}

fn public_key_of(key: &SigningKey) -> Result<[u8; PUB_LEN], SignError> {
    key.verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .map_err(|_| SignError::Malformed)
}

/// The default host signer: a P-256 key in a passphrase-encrypted file (ADR-0017).
///
/// Presence means typing the passphrase at the local terminal for each signature; nothing
/// signs without it. The decrypted scalar and the derived key live only inside one `sign` call
/// and are zeroized when it returns.
pub struct PassphraseSigner {
    path: PathBuf,
    public_key: [u8; PUB_LEN],
    prompt: Mutex<Box<dyn PassphrasePrompt + Send>>,
}

impl PassphraseSigner {
    /// Create a new key file at `path` with the production KDF parameters.
    ///
    /// Asks for the passphrase twice; refuses a mismatch and anything shorter than
    /// [`MIN_PASSPHRASE_CHARS`] characters, and never overwrites: anything already at `path`,
    /// including a file that appears while the prompts are open, gives
    /// `KeyFile(BlobError::AlreadyExists)` and is left untouched. Only "not found" counts as
    /// absent; another `symlink_metadata` error is returned as `Io`.
    ///
    /// Nothing is written on any error **except** `KeyFile(BlobError::DirSync)`: then the key
    /// file is already in place and usable, and the error means only that its directory entry
    /// may not survive a crash (the signer is not returned; call `open` to use the file).
    pub fn create(
        path: &Path,
        prompt: Box<dyn PassphrasePrompt + Send>,
    ) -> Result<Self, SignError> {
        Self::create_inner(path, prompt, KdfParams::DEFAULT, false)
    }

    /// Like [`create`](Self::create) with explicit (cheap) parameters. Tests only.
    #[cfg(feature = "test-support")]
    pub fn create_with_params(
        path: &Path,
        prompt: Box<dyn PassphrasePrompt + Send>,
        params: KdfParams,
    ) -> Result<Self, SignError> {
        Self::create_inner(path, prompt, params, true)
    }

    fn create_inner(
        path: &Path,
        prompt: Box<dyn PassphrasePrompt + Send>,
        params: KdfParams,
        allow_weak: bool,
    ) -> Result<Self, SignError> {
        Self::create_inner_with(path, prompt, params, allow_weak, &sync_dir)
    }

    /// `create_inner` with an injectable directory sync, so the `DirSync` path is testable.
    pub(crate) fn create_inner_with(
        path: &Path,
        mut prompt: Box<dyn PassphrasePrompt + Send>,
        params: KdfParams,
        allow_weak: bool,
        sync: &dyn Fn(&Path) -> std::io::Result<()>,
    ) -> Result<Self, SignError> {
        check_v1_cost(params, allow_weak)?;
        // Only "not found" means absent; any other error (permissions, not a directory) is
        // returned. This is a courtesy check before the prompts; the no-replace install in
        // `write_blob_new` is what guarantees an existing file is never overwritten.
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(BlobError::AlreadyExists.into()),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(SignError::Io(e)),
        }
        let first = prompt.passphrase("protect the new host signing key")?;
        let second = prompt.passphrase("confirm the new host signing key")?;
        if first.as_bytes() != second.as_bytes() {
            return Err(SignError::PassphraseMismatch);
        }
        if first.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(SignError::PassphraseTooShort);
        }

        let key = loop {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|e| SignError::Io(std::io::Error::other(e)))?;
            if let Ok(k) = SigningKey::from_slice(&seed[..]) {
                break k;
            }
        };
        let public_key = public_key_of(&key)?;
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut salt).map_err(|e| SignError::Io(std::io::Error::other(e)))?;
        getrandom::fill(&mut nonce).map_err(|e| SignError::Io(std::io::Error::other(e)))?;

        let mut header = Vec::with_capacity(FILE_LEN);
        header.extend_from_slice(MAGIC);
        header.push(VERSION);
        header.extend_from_slice(&params.m_kib.to_be_bytes());
        header.extend_from_slice(&params.t.to_be_bytes());
        header.extend_from_slice(&params.p.to_be_bytes());
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce);
        header.extend_from_slice(&public_key);
        debug_assert_eq!(header.len(), HEADER_LEN);

        let kdf_key = derive_key(&first, params, &salt)?;
        // Capacity for the tag up front: the encryption must not reallocate (and so leave a
        // copy of the scalar behind).
        let mut buf = Zeroizing::new(Vec::with_capacity(CT_LEN));
        // Moved straight into a `Zeroizing`: no unzeroized temporary of the scalar is bound.
        let scalar = Zeroizing::new(key.to_bytes());
        buf.extend_from_slice(&scalar[..]);
        drop(scalar);
        cipher(&kdf_key)?
            .encrypt_in_place(&xnonce(&nonce)?, &header, &mut *buf)
            .map_err(|_| SignError::Malformed)?;
        header.extend_from_slice(&buf);
        write_blob_new_with(path, &header, sync)?;
        Ok(Self {
            path: path.to_path_buf(),
            public_key,
            prompt: Mutex::new(prompt),
        })
    }

    /// Open an existing key file. Reads only the header: no passphrase is asked and nothing is
    /// decrypted. `prompt` is used later, by `sign`.
    pub fn open(path: &Path, prompt: Box<dyn PassphrasePrompt + Send>) -> Result<Self, SignError> {
        Self::open_inner(path, prompt, ALLOW_WEAK)
    }

    pub(crate) fn open_inner(
        path: &Path,
        prompt: Box<dyn PassphrasePrompt + Send>,
        allow_weak: bool,
    ) -> Result<Self, SignError> {
        let bytes = read_blob(path)?;
        let parsed = parse(&bytes, allow_weak)?;
        Ok(Self {
            path: path.to_path_buf(),
            public_key: parsed.public_key,
            prompt: Mutex::new(prompt),
        })
    }
}

impl Signer for PassphraseSigner {
    fn public_key(&self) -> [u8; 65] {
        self.public_key
    }

    /// Asks the passphrase once, derives the key, decrypts, signs, zeroizes.
    ///
    /// The file is read again on every call; if it no longer holds the public key this signer
    /// was opened with, nothing is signed.
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], SignError> {
        use p256::ecdsa::signature::Signer as _;

        let bytes = read_blob(&self.path)?;
        let parsed = parse(&bytes, ALLOW_WEAK)?;
        if parsed.public_key != self.public_key {
            return Err(SignError::KeyFileCorrupt);
        }
        let passphrase = {
            let mut prompt = self
                .prompt
                .lock()
                .map_err(|_| SignError::Internal("passphrase prompt unavailable"))?;
            prompt.passphrase("authorize a registry change")?
        };
        let kdf_key = derive_key(&passphrase, parsed.params, parsed.salt)?;
        drop(passphrase);
        let mut buf = Zeroizing::new(Vec::with_capacity(CT_LEN));
        buf.extend_from_slice(parsed.ciphertext);
        cipher(&kdf_key)?
            .decrypt_in_place(&xnonce(parsed.nonce)?, parsed.aad, &mut *buf)
            .map_err(|_| SignError::PresenceNotGiven)?;
        let key = SigningKey::from_slice(&buf).map_err(|_| SignError::KeyFileCorrupt)?;
        if public_key_of(&key)? != self.public_key {
            return Err(SignError::KeyFileCorrupt);
        }
        let sig: Signature = key.sign(msg);
        Ok(sig.normalize_s().to_bytes().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::BlobError;

    const CHEAP: KdfParams = KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    };
    const PASS: &str = "correct horse battery";

    /// Answers every prompt with a fixed passphrase.
    struct Fixed(&'static str);
    impl PassphrasePrompt for Fixed {
        fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
            Ok(Zeroizing::new(self.0.to_owned()))
        }
    }

    /// Panics when asked, to poison the signer's prompt mutex.
    struct Panics;
    impl PassphrasePrompt for Panics {
        fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
            panic!("prompt panicked on purpose");
        }
    }

    #[test]
    fn terminal_prompt_errors_map_eof_and_interrupt_to_cancelled() {
        for kind in [ErrorKind::UnexpectedEof, ErrorKind::Interrupted] {
            assert!(matches!(
                map_prompt_error(kind.into()),
                SignError::Cancelled
            ));
        }
        assert!(matches!(
            map_prompt_error(ErrorKind::PermissionDenied.into()),
            SignError::Io(_)
        ));
    }

    #[test]
    fn create_reports_dir_sync_failure_with_the_key_file_in_place() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("host.key");
        let failing = |_: &Path| Err(std::io::Error::other("injected fsync failure"));
        let r = PassphraseSigner::create_inner_with(
            &path,
            Box::new(Fixed(PASS)),
            CHEAP,
            true,
            &failing,
        );
        assert!(
            matches!(r, Err(SignError::KeyFile(BlobError::DirSync(_)))),
            "{:?}",
            r.err()
        );
        // The key file is in place and usable.
        let s = PassphraseSigner::open_inner(&path, Box::new(Fixed(PASS)), true).unwrap();
        assert!(s.sign(b"m").is_ok());
    }

    /// Pins the constant to the feature. Limit: test builds always enable `test-support` (self
    /// dev-dependency), where this assertion is true for both the real constant and a mutant
    /// `true`; it only bites in a build without the feature. The production refusal itself is
    /// covered through `check_kdf_params(.., false)` and `open_inner(.., false)`.
    #[test]
    fn allow_weak_is_exactly_the_test_support_feature() {
        assert_eq!(ALLOW_WEAK, cfg!(feature = "test-support"));
        let weak = KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        assert!(matches!(
            check_kdf_params(weak, false),
            Err(SignError::WeakKdfParams)
        ));
        assert!(check_kdf_params(weak, true).is_ok());
        assert!(check_kdf_params(KdfParams::DEFAULT, false).is_ok());
    }

    #[test]
    fn open_refuses_a_weak_parameter_file_unless_weak_is_allowed() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("host.key");
        PassphraseSigner::create_inner(&path, Box::new(Fixed(PASS)), CHEAP, true).unwrap();
        let r = PassphraseSigner::open_inner(&path, Box::new(Fixed(PASS)), false);
        assert!(matches!(r, Err(SignError::WeakKdfParams)), "{:?}", r.err());
        assert!(PassphraseSigner::open_inner(&path, Box::new(Fixed(PASS)), true).is_ok());
    }

    #[test]
    fn poisoned_prompt_lock_is_an_internal_error_not_a_hardware_one() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("host.key");
        PassphraseSigner::create_inner(&path, Box::new(Fixed(PASS)), CHEAP, true).unwrap();
        let s = PassphraseSigner::open_inner(&path, Box::new(Panics), true).unwrap();
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.sign(b"m")));
        assert!(first.is_err(), "the prompt panics inside the lock");
        let r = s.sign(b"m");
        assert!(matches!(r, Err(SignError::Internal(_))), "{:?}", r.err());
        assert_eq!(
            r.unwrap_err().to_string(),
            "signing key unavailable: passphrase prompt unavailable"
        );
    }
}
