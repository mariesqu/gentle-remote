//! Enrolment store: which host credential keys may mint which `{sub, prof, org?, relayHostId}`.
//!
//! One JSON file, `<key file>.enrol`, owner-only like the key file and changed under the same
//! advisory lock with the same atomic replace. A key is never removed: `revoke` flips its status,
//! so a revoked key can't be enrolled again. Several active keys may share one `relayHostId`
//! (rotation: enrol the new key, then revoke the old one).
use std::{
    io::Read,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::PublicKey;
use serde::{Deserialize, Serialize};

use crate::{
    IssuerError, KeyStore, MintRequest, mint_auth::keyid_of, store::Fingerprint, store::io_err,
};

const FILE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnrolStatus {
    Active,
    Revoked,
}

/// One enrolled host credential key. `pubkey` is base64url of the 65-byte SEC1 uncompressed point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrolment {
    pub keyid: String,
    pub pubkey: String,
    pub sub: String,
    pub prof: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub org: Option<String>,
    pub relay_host_id: String,
    pub status: EnrolStatus,
    pub created: u64,
}

impl Enrolment {
    /// The only identity a token for this key may carry.
    pub fn mint_request(&self) -> MintRequest {
        MintRequest {
            sub: self.sub.clone(),
            prof: self.prof.clone(),
            org: self.org.clone(),
            relay_host_id: self.relay_host_id.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct EnrolFile {
    version: u32,
    hosts: Vec<Enrolment>,
}

/// Last parsed enrolment file version; see [`KeyStore::enrolments`].
#[derive(Default)]
pub struct EnrolCache(Mutex<Option<(Fingerprint, Arc<Vec<Enrolment>>)>>);

fn parse(f: &mut std::fs::File, path: &std::path::Path) -> Result<Vec<Enrolment>, IssuerError> {
    let mut buf = Vec::new();
    f.take(1024 * 1024)
        .read_to_end(&mut buf)
        .map_err(|e| io_err(path, e))?;
    let file: EnrolFile = serde_json::from_slice(&buf)
        .map_err(|_| IssuerError::Corrupt("not valid enrolment file json"))?;
    if file.version != FILE_VERSION {
        return Err(IssuerError::Corrupt("unsupported enrolment file version"));
    }
    Ok(file.hosts)
}

fn not_found(e: &IssuerError) -> bool {
    matches!(e, IssuerError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
}

impl KeyStore {
    fn enrol_path(&self) -> PathBuf {
        self.sibling(".enrol")
    }

    /// Reads the file (checked like the key file); a missing file is an empty store.
    fn read_enrol(&self) -> Result<Vec<Enrolment>, IssuerError> {
        let path = self.enrol_path();
        match self.open_checked_at(&path) {
            Ok((mut f, _)) => parse(&mut f, &path),
            Err(e) if not_found(&e) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn write_enrol(&self, hosts: Vec<Enrolment>) -> Result<(), IssuerError> {
        let file = EnrolFile {
            version: FILE_VERSION,
            hosts,
        };
        self.write_to(&self.enrol_path(), &file)
    }

    /// Enrols a host credential key (`pubkey`: base64url SEC1 uncompressed point) for exactly
    /// `who`. Refuses a key that is already enrolled, revoked or not. Returns the `keyid`.
    pub fn enrol(&self, pubkey: &str, who: &MintRequest, now: u64) -> Result<String, IssuerError> {
        let bad = |s: &str| s.is_empty() || s.len() > 256;
        if bad(&who.sub)
            || bad(&who.prof)
            || bad(&who.relay_host_id)
            || who.org.as_deref().is_some_and(bad)
        {
            return Err(IssuerError::InvalidRequest(
                "sub, prof, org and host id must be 1..=256 bytes",
            ));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(pubkey)
            .ok()
            .filter(|r| r.len() == 65 && r[0] == 4 && PublicKey::from_sec1_bytes(r).is_ok())
            .ok_or(IssuerError::InvalidRequest(
                "pubkey must be a base64url uncompressed P-256 point",
            ))?;
        let keyid = keyid_of(&raw);
        let _lock = self.lock()?;
        let mut hosts = self.read_enrol()?;
        if hosts.iter().any(|h| h.keyid == keyid) {
            return Err(IssuerError::InvalidRequest("key is already enrolled"));
        }
        hosts.push(Enrolment {
            keyid: keyid.clone(),
            pubkey: pubkey.to_owned(),
            sub: who.sub.clone(),
            prof: who.prof.clone(),
            org: who.org.clone(),
            relay_host_id: who.relay_host_id.clone(),
            status: EnrolStatus::Active,
            created: now,
        });
        self.write_enrol(hosts)?;
        Ok(keyid)
    }

    /// Stops `keyid` minting. Idempotent; an unknown `keyid` changes nothing and is an error.
    pub fn revoke(&self, keyid: &str) -> Result<(), IssuerError> {
        let _lock = self.lock()?;
        let mut hosts = self.read_enrol()?;
        let host = hosts
            .iter_mut()
            .find(|h| h.keyid == keyid)
            .ok_or(IssuerError::InvalidRequest("unknown keyid"))?;
        if host.status == EnrolStatus::Revoked {
            return Ok(());
        }
        host.status = EnrolStatus::Revoked;
        self.write_enrol(hosts)
    }

    pub fn list(&self) -> Result<Vec<Enrolment>, IssuerError> {
        self.read_enrol()
    }

    /// Current enrolments for `serve`: the file is opened and checked on every call but parsed only
    /// when its identity (inode, size, mtime) changed, so `revoke` applies to the next request.
    pub fn enrolments(&self, cache: &EnrolCache) -> Result<Arc<Vec<Enrolment>>, IssuerError> {
        let path = self.enrol_path();
        let (mut f, meta) = match self.open_checked_at(&path) {
            Ok(opened) => opened,
            Err(e) if not_found(&e) => return Ok(Arc::default()),
            Err(e) => return Err(e),
        };
        let fingerprint = Fingerprint::of(&meta);
        let mut slot = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((cached, hosts)) = slot.as_ref()
            && *cached == fingerprint
        {
            return Ok(Arc::clone(hosts));
        }
        let hosts = Arc::new(parse(&mut f, &path)?);
        *slot = Some((fingerprint, Arc::clone(&hosts)));
        Ok(hosts)
    }
}
