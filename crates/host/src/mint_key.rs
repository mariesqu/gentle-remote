//! The per-host relay-pass credential (ADR-0025) and the `mint-key` command.
//!
//! The credential is a P-256 key whose public half the owner enrols on the issuer once. The host
//! signs every pass request with it, so `serve` can fetch passes unattended: the file is not
//! passphrase-protected (the registry signer is, and `serve` cannot prompt). It is a private
//! file written like the host identity: 0600, an owner check on read, atomic, never replacing.
//!
//! **File format** (33 bytes): one version byte (`1`), then the 32-byte big-endian P-256
//! secret scalar. The public key is derived on load, never stored.
//!
//! **Rotation** never leaves the host without a working key: `mint-key --rotate` writes a second
//! key beside the first (`<file>.new`), the owner enrols it, and `mint-key --activate` moves it
//! over the first in one atomic rename. Only then does the owner revoke the old key.
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_host_identity::HostIdentityStore;
use gentle_remote_host_signer::{BlobError, read_blob, write_blob, write_blob_new};
use gentle_remote_relay::HostIdentity;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::init::check_parent;

const VERSION: u8 = 1;
const FILE_LEN: usize = 33;
const INVALID: &str = "the mint credential file is not a valid credential";

/// The credential key. The secret zeroizes on drop and never appears in `Debug`.
pub struct MintKey {
    key: SigningKey,
}

impl std::fmt::Debug for MintKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintKey")
            .field("keyid", &self.keyid())
            .finish_non_exhaustive()
    }
}

/// `base64url(SHA-256(SEC1 uncompressed point))`: how the issuer names a credential key.
pub fn keyid_of(sec1_uncompressed: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(sec1_uncompressed))
}

impl MintKey {
    fn generate() -> Result<Self, std::io::Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        loop {
            getrandom::fill(&mut *seed).map_err(std::io::Error::other)?;
            // A scalar of zero or above the group order is not a key; drawing again is how every
            // implementation picks one.
            if let Ok(key) = SigningKey::from_slice(&seed[..]) {
                return Ok(Self { key });
            }
        }
    }

    /// Generates a key and writes it to a file that must not exist yet (0600, atomic).
    pub fn create_new(path: &Path) -> Result<Self, BlobError> {
        let key = Self::generate()?;
        write_blob_new(path, &key.file_bytes())?;
        Ok(key)
    }

    fn file_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(FILE_LEN));
        out.push(VERSION);
        out.extend_from_slice(&self.key.to_bytes());
        out
    }

    /// Reads a credential file: private (0600 or stricter), owned by the user, a regular file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes =
            read_blob(path).map_err(|e| format!("could not read the mint credential: {e}"))?;
        if bytes.len() != FILE_LEN || bytes[0] != VERSION {
            return Err(INVALID.into());
        }
        let key = SigningKey::from_slice(&bytes[1..]).map_err(|_| INVALID)?;
        Ok(Self { key })
    }

    /// The 65-byte uncompressed SEC1 point.
    pub fn public_sec1(&self) -> Vec<u8> {
        self.key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// The public key as the owner enrols it: unpadded base64url of the SEC1 point.
    pub fn pubkey_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public_sec1())
    }

    pub fn keyid(&self) -> String {
        keyid_of(&self.public_sec1())
    }

    /// ECDSA P-256 over SHA-256 of `message`, compact `r || s` with `s` in the low half of the
    /// group order, as the issuer requires.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature: Signature = self.key.sign(message);
        let mut out = [0u8; 64];
        out.copy_from_slice(&signature.normalize_s().to_bytes());
        out
    }
}

/// Where a rotation's second key waits: the credential file's name plus `.new`.
pub fn pending_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".new");
    path.with_file_name(name)
}

/// What the `mint-key` command does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Create the credential (first time, or on an install that predates it).
    Create,
    /// Write a second key beside the first.
    Rotate,
    /// Move the second key over the first.
    Activate,
}

/// The lines that tell the owner what to run on the issuer.
pub fn enrol_lines(pubkey: &str, keyid: &str, host_id: &str) -> String {
    format!(
        "Public key (SEC1, base64url): {pubkey}\nKey ID: {keyid}\nEnrol this Mac on the relay server, over SSH (fill in the <...> values):\n  gentle-remote-issuer enrol --pubkey {pubkey} --sub <SUB> --prof <PROF> --host-id={host_id}\nAdd --org <ORG> if this identity has an organization.\n"
    )
}

fn refusal(path: &Path) -> String {
    format!("refusing to overwrite existing file: {}", path.display())
}

fn exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err("could not inspect target path".into()),
    }
}

fn relay_host_id(identity_file: &Path) -> Result<String, String> {
    let keys = HostIdentityStore::new(identity_file)
        .load()
        .map_err(|_| "could not load host identity")?;
    Ok(HostIdentity::from_keys(keys).relay_host_id().to_owned())
}

/// Writes a new key that must not exist yet. One that failed only its directory sync is in place
/// but may not survive a crash, so it is removed rather than reported as made.
fn write_new(path: &Path) -> Result<MintKey, String> {
    check_parent(path)?;
    if exists(path)? {
        return Err(refusal(path));
    }
    MintKey::create_new(path).map_err(|e| match e {
        BlobError::AlreadyExists => refusal(path),
        BlobError::DirSync(_) => {
            let _ = fs::remove_file(path);
            "could not create the mint credential".into()
        }
        _ => "could not create the mint credential".into(),
    })
}

/// Runs `mint-key` and returns what to print. `identity_file` is needed to print the relay host
/// ID for [`Mode::Create`] and [`Mode::Rotate`].
pub fn run(path: &Path, identity_file: Option<&Path>, mode: Mode) -> Result<String, String> {
    if mode == Mode::Activate {
        return activate(path);
    }
    let identity_file =
        identity_file.ok_or("mint-key needs --identity-file to print the relay host ID")?;
    let host_id = relay_host_id(identity_file)?;
    if mode == Mode::Create {
        let key = write_new(path)?;
        return Ok(format!(
            "Mint credential created: {}\nRelay host ID: {host_id}\n{}",
            path.display(),
            enrol_lines(&key.pubkey_b64u(), &key.keyid(), &host_id)
        ));
    }
    if !exists(path)? {
        return Err(format!(
            "no mint credential at {}; create it first with mint-key and no --rotate",
            path.display()
        ));
    }
    let pending = pending_path(path);
    if exists(&pending)? {
        return Err(format!(
            "a rotation is already pending: {}; run mint-key --activate, or remove that file to start over",
            pending.display()
        ));
    }
    let key = write_new(&pending)?;
    Ok(format!(
        "New mint credential written: {}\nRelay host ID: {host_id}\n{}Once it is enrolled, run: gentle-remote mint-key --mint-key-file {} --activate\n",
        pending.display(),
        enrol_lines(&key.pubkey_b64u(), &key.keyid(), &host_id),
        path.display()
    ))
}

fn activate(path: &Path) -> Result<String, String> {
    // The same directory rule as creating the file: whoever can write there can swap the key.
    check_parent(path)?;
    let pending = pending_path(path);
    if !exists(&pending)? {
        return Err(format!(
            "no pending rotation: {} does not exist",
            pending.display()
        ));
    }
    let new = MintKey::load(&pending)?;
    let old = MintKey::load(path).ok();
    // The install comes first and the removal last, so a crash between them leaves both files
    // holding the new key. Running `--activate` again then finds that, removes the pending file
    // and names no key to revoke: the active one must never be offered for revocation.
    if old.as_ref().is_some_and(|old| old.keyid() == new.keyid()) {
        let mut out = format!(
            "Mint credential already active: {} holds key {}.\n",
            path.display(),
            new.keyid()
        );
        match fs::remove_file(&pending) {
            Ok(()) => out.push_str("The pending file was removed.\n"),
            Err(_) => out.push_str(&format!(
                "warning: could not remove {}; remove it by hand\n",
                pending.display()
            )),
        }
        out.push_str(
            "If the previous key is still enrolled, find its key ID with: gentle-remote-issuer list\n",
        );
        return Ok(out);
    }
    // A directory sync failure after the rename leaves the new key in place; only the durability
    // is in doubt, and the file this replaced is already gone, so carry on.
    match write_blob(path, &new.file_bytes()) {
        Ok(()) | Err(BlobError::DirSync(_)) => {}
        Err(_) => return Err("could not install the new mint credential".into()),
    }
    let mut out = format!(
        "Mint credential rotated: {} now holds key {}.\nRestart gentle-remote serve to use it.\n",
        path.display(),
        new.keyid()
    );
    match old {
        Some(old) => out.push_str(&format!(
            "Revoke the old key on the relay server once the new one is enrolled:\n  gentle-remote-issuer revoke --keyid={}\n",
            old.keyid()
        )),
        None => out.push_str(
            "The old credential could not be read; find its key ID with: gentle-remote-issuer list\n",
        ),
    }
    if fs::remove_file(&pending).is_err() {
        out.push_str(&format!(
            "warning: could not remove {}; remove it by hand\n",
            pending.display()
        ));
    }
    Ok(out)
}
