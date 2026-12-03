//! Owner-only key file: load with permission/owner checks, atomic rewrite.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::SigningKey;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};

use crate::{Issuer, IssuerError, RETIRE_GRACE_SECS, SigningEntry, kid_for};

const FILE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct KeyFile {
    version: u32,
    issuer: String,
    keys: Vec<StoredKey>,
}

#[derive(Serialize, Deserialize)]
struct StoredKey {
    kid: String,
    /// base64url P-256 private scalar (32 bytes).
    secret: String,
    not_before: u64,
    retire_after: Option<u64>,
}

/// Result of [`KeyStore::rotate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub kid: String,
    /// Unix seconds from which the new key signs tokens.
    pub active_from: u64,
}

/// Handle to the key file; every operation re-reads it so a running `serve` sees rotations.
#[derive(Debug, Clone)]
pub struct KeyStore {
    path: PathBuf,
}

fn io_err(path: &Path, source: std::io::Error) -> IssuerError {
    IssuerError::Io {
        path: path.display().to_string(),
        source,
    }
}

fn new_signing_key() -> Result<SigningKey, IssuerError> {
    loop {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| IssuerError::Random)?;
        if let Ok(k) = SigningKey::from_slice(&bytes) {
            return Ok(k);
        }
    }
}

fn stored(key: &SigningKey, not_before: u64) -> StoredKey {
    StoredKey {
        kid: kid_for(key),
        secret: URL_SAFE_NO_PAD.encode(key.to_bytes()),
        not_before,
        retire_after: None,
    }
}

impl KeyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates the key file with one active key. Never overwrites existing key material.
    /// Returns the new `kid`.
    pub fn generate(&self, issuer: &str, now: u64) -> Result<String, IssuerError> {
        if issuer.is_empty() {
            return Err(IssuerError::InvalidRequest("issuer must not be empty"));
        }
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| io_err(dir, e))?;
        }
        let key = stored(&new_signing_key()?, now);
        let kid = key.kid.clone();
        let file = KeyFile {
            version: FILE_VERSION,
            issuer: issuer.to_owned(),
            keys: vec![key],
        };
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => {
                    IssuerError::AlreadyExists(self.path.display().to_string())
                }
                _ => io_err(&self.path, e),
            })?;
        f.write_all(&serde_json::to_vec(&file).expect("key file serializes"))
            .map_err(|e| io_err(&self.path, e))?;
        f.sync_all().map_err(|e| io_err(&self.path, e))?;
        Ok(kid)
    }

    pub fn load(&self) -> Result<Issuer, IssuerError> {
        let file = self.read()?;
        let mut keys = Vec::with_capacity(file.keys.len());
        for k in file.keys {
            let secret = URL_SAFE_NO_PAD
                .decode(&k.secret)
                .map_err(|_| IssuerError::Corrupt("key encoding"))?;
            let key =
                SigningKey::from_slice(&secret).map_err(|_| IssuerError::Corrupt("key value"))?;
            if kid_for(&key) != k.kid {
                return Err(IssuerError::Corrupt("kid does not match key"));
            }
            keys.push(SigningEntry {
                kid: k.kid,
                key,
                not_before: k.not_before,
                retire_after: k.retire_after,
            });
        }
        Ok(Issuer {
            issuer: file.issuer,
            keys,
        })
    }

    /// Adds a new key that signs from `now + activate_delay_secs`, schedules the previous keys for
    /// retirement and prunes keys that already retired.
    pub fn rotate(&self, now: u64, activate_delay_secs: u64) -> Result<Rotation, IssuerError> {
        let mut file = self.read()?;
        let active_from = now.saturating_add(activate_delay_secs);
        let retire_at = active_from.saturating_add(RETIRE_GRACE_SECS);
        // Drop retired keys, and keys still pending activation: a pending key never signed, and
        // keeping it would let it take signing back from this newer rotation later.
        file.keys
            .retain(|k| k.retire_after.is_none_or(|r| r > now) && k.not_before <= now);
        // The key signing now stops when the new key activates, so it retires exactly one grace
        // period later (any earlier time was computed for a pending key dropped above). Keys that
        // already stopped signing keep their earlier retirement.
        let signing = file.keys.iter().map(|k| k.not_before).max();
        for k in &mut file.keys {
            k.retire_after = if Some(k.not_before) == signing {
                Some(retire_at)
            } else {
                Some(k.retire_after.map_or(retire_at, |r| r.min(retire_at)))
            };
        }
        let key = stored(&new_signing_key()?, active_from);
        let rotation = Rotation {
            kid: key.kid.clone(),
            active_from,
        };
        file.keys.push(key);
        self.write(&file)?;
        Ok(rotation)
    }

    fn read(&self) -> Result<KeyFile, IssuerError> {
        let path = self.path.display().to_string();
        let f: File = OpenOptions::new()
            .read(true)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&self.path)
            .map_err(|e| io_err(&self.path, e))?;
        // Checks run on the opened descriptor, so they cannot be raced by swapping the path.
        let meta = f.metadata().map_err(|e| io_err(&self.path, e))?;
        if !meta.is_file() {
            return Err(IssuerError::NotRegularFile(path));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(IssuerError::InsecurePermissions {
                path,
                mode: meta.mode() & 0o777,
            });
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(IssuerError::WrongOwner(path));
        }
        let mut buf = Vec::new();
        f.take(1024 * 1024)
            .read_to_end(&mut buf)
            .map_err(|e| io_err(&self.path, e))?;
        let file: KeyFile = serde_json::from_slice(&buf)
            .map_err(|_| IssuerError::Corrupt("not valid key file json"))?;
        if file.version != FILE_VERSION {
            return Err(IssuerError::Corrupt("unsupported key file version"));
        }
        Ok(file)
    }

    /// Atomic replace: write a private temp file next to the target, fsync, rename.
    fn write(&self, file: &KeyFile) -> Result<(), IssuerError> {
        let mut tmp_name = self.path.file_name().unwrap_or_default().to_os_string();
        let mut nonce = [0u8; 6];
        getrandom::fill(&mut nonce).map_err(|_| IssuerError::Random)?;
        tmp_name.push(format!(".tmp-{}", URL_SAFE_NO_PAD.encode(nonce)));
        let tmp = self.path.with_file_name(tmp_name);
        let result = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&serde_json::to_vec(file).expect("key file serializes"))?;
            f.sync_all()?;
            fs::rename(&tmp, &self.path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(io_err(&self.path, e));
        }
        Ok(())
    }
}
