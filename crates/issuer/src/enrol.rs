//! Enrolment store: which host credential keys may mint which `{sub, prof, org?, relayHostId}`.
//!
//! One JSON file, `<key file>.enrol`, owner-only like the key file and changed under the same
//! advisory lock with the same atomic replace. A key is never removed: `revoke` flips its status,
//! so a revoked key can't be enrolled again until `prune` drops the record, and `prune` keeps the
//! bare key id as a tombstone so it still can't. The file is capped at [`MAX_ENROL_FILE_BYTES`]
//! (read and write); tombstones are 46 bytes each, so the cap bounds them too (about 22,000
//! pruned keys, far beyond a self-hosted relay) and `enrol` refuses before the file outgrows it. Several active keys may share one `relayHostId`
//! (rotation: enrol the new key, then revoke the old one).
//!
//! # Versions and rollback
//! The file is versioned (currently 2; version 1 files are still read and rewritten as 2). A
//! binary that does not know a file's version refuses it (`Corrupt`, fail closed) instead of
//! guessing, so a downgrade can never silently drop tombstones. There is no downgrade path by
//! design: no earlier release has an enrolment file (the version 1 layouts only ever existed on
//! the unmerged development branch), so rolling back to a release without minting just stops
//! reading the file, and it stays in place for a later upgrade.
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

/// Version 2 added `revoked_at` and `tombstones`; version 1 files are read and rewritten as 2. A
/// binary that only knows version 1 refuses a version 2 file instead of dropping its tombstones.
const FILE_VERSION: u32 = 2;
const OLDEST_READABLE_VERSION: u32 = 1;
/// Largest enrolment file `serve` and the CLI will read, and the most `enrol` will write.
pub const MAX_ENROL_FILE_BYTES: u64 = 1024 * 1024;
/// What a later `revoke` adds to one record (`,"revoked_at":<u64>` and a longer status).
const REVOKE_HEADROOM: usize = 40;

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
    /// When `revoke` ran; absent on records revoked before it was recorded.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub revoked_at: Option<u64>,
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
    /// Key ids of pruned records, so they can never be enrolled again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tombstones: Vec<String>,
}

/// Last parsed enrolment file version; see [`KeyStore::enrolments`].
#[derive(Default)]
pub struct EnrolCache(Mutex<Option<(Fingerprint, Arc<Vec<Enrolment>>)>>);

fn parse(
    f: &mut std::fs::File,
    path: &std::path::Path,
    limit: u64,
) -> Result<EnrolFile, IssuerError> {
    let mut buf = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| io_err(path, e))?;
    if buf.len() as u64 > limit {
        return Err(IssuerError::EnrolTooLarge(
            path.display().to_string(),
            limit,
        ));
    }
    let file: EnrolFile = serde_json::from_slice(&buf)
        .map_err(|_| IssuerError::Corrupt("not valid enrolment file json"))?;
    if !(OLDEST_READABLE_VERSION..=FILE_VERSION).contains(&file.version) {
        return Err(IssuerError::Corrupt("unsupported enrolment file version"));
    }
    Ok(file)
}

fn text_ok(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}')
        })
}

/// The relay's `relayHostId`: 16 characters of base64url.
fn host_id_ok(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn not_found(e: &IssuerError) -> bool {
    matches!(e, IssuerError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
}

impl KeyStore {
    fn enrol_path(&self) -> PathBuf {
        self.sibling(".enrol")
    }

    /// Reads the file (checked like the key file); a missing file is an empty store.
    fn read_enrol(&self) -> Result<EnrolFile, IssuerError> {
        let path = self.enrol_path();
        match self.open_checked_at(&path) {
            Ok((mut f, _)) => parse(&mut f, &path, self.enrol_limit()),
            Err(e) if not_found(&e) => Ok(EnrolFile {
                version: FILE_VERSION,
                hosts: Vec::new(),
                tombstones: Vec::new(),
            }),
            Err(e) => Err(e),
        }
    }

    fn write_enrol(&self, file: &mut EnrolFile) -> Result<(), IssuerError> {
        file.version = FILE_VERSION;
        self.write_to(&self.enrol_path(), file)
    }

    /// Enrols a host credential key (`pubkey`: base64url SEC1 uncompressed point) for exactly
    /// `who`. Refuses a key that is already enrolled, revoked or not. Returns the `keyid`.
    pub fn enrol(&self, pubkey: &str, who: &MintRequest, now: u64) -> Result<String, IssuerError> {
        if !text_ok(&who.sub) || !text_ok(&who.prof) || !who.org.as_deref().is_none_or(text_ok) {
            return Err(IssuerError::InvalidRequest(
                "sub, prof and org must be 1..=256 bytes without control or invisible characters",
            ));
        }
        if !host_id_ok(&who.relay_host_id) {
            return Err(IssuerError::InvalidRequest(
                "host id must be 16 characters of A-Z a-z 0-9 _ -",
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
        let mut file = self.read_enrol()?;
        if file.hosts.iter().any(|h| h.keyid == keyid) || file.tombstones.contains(&keyid) {
            return Err(IssuerError::InvalidRequest("key is already enrolled"));
        }
        file.hosts.push(Enrolment {
            keyid: keyid.clone(),
            pubkey: pubkey.to_owned(),
            sub: who.sub.clone(),
            prof: who.prof.clone(),
            org: who.org.clone(),
            relay_host_id: who.relay_host_id.clone(),
            status: EnrolStatus::Active,
            revoked_at: None,
            created: now,
        });
        // Leave room for every record to be revoked later: `revoke` must always fit.
        let size = serde_json::to_vec(&file).map_or(usize::MAX, |v| v.len());
        let active = file.hosts.len();
        if size.saturating_add(active * REVOKE_HEADROOM) as u64 > self.enrol_limit() {
            return Err(IssuerError::EnrolFull(self.enrol_limit()));
        }
        self.write_enrol(&mut file)?;
        Ok(keyid)
    }

    /// Stops `keyid` minting. Idempotent; an unknown `keyid` changes nothing and is an error.
    pub fn revoke(&self, keyid: &str, now: u64) -> Result<(), IssuerError> {
        let _lock = self.lock()?;
        let mut file = self.read_enrol()?;
        let host = file
            .hosts
            .iter_mut()
            .find(|h| h.keyid == keyid)
            .ok_or(IssuerError::InvalidRequest("unknown keyid"))?;
        if host.status == EnrolStatus::Revoked {
            return Ok(());
        }
        host.status = EnrolStatus::Revoked;
        host.revoked_at = Some(now);
        self.write_enrol(&mut file)
    }

    /// Drops revoked records revoked at least `min_age_secs` ago (0 drops all of them), keeping
    /// their key ids as tombstones so they still can't be enrolled. Returns how many it dropped.
    pub fn prune(&self, min_age_secs: u64, now: u64) -> Result<usize, IssuerError> {
        let _lock = self.lock()?;
        let mut file = self.read_enrol()?;
        let (drop, keep): (Vec<_>, Vec<_>) = file.hosts.drain(..).partition(|h| {
            h.status == EnrolStatus::Revoked
                && now.saturating_sub(h.revoked_at.unwrap_or(h.created)) >= min_age_secs
        });
        file.hosts = keep;
        if drop.is_empty() {
            return Ok(0);
        }
        file.tombstones.extend(drop.iter().map(|h| h.keyid.clone()));
        self.write_enrol(&mut file)?;
        Ok(drop.len())
    }

    pub fn list(&self) -> Result<Vec<Enrolment>, IssuerError> {
        Ok(self.read_enrol()?.hosts)
    }

    /// Current enrolments for `serve`: the file is opened and checked on every call but parsed only
    /// when its identity (inode, size, mtime) changed, so `revoke` applies to the next request.
    /// A changed file that is corrupt, of another version or over the size cap is an error on
    /// every call until it is valid again: the previously parsed version is never served in its
    /// place, so a damaged file fails closed instead of silently honouring revoked keys.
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
        let hosts = Arc::new(parse(&mut f, &path, self.enrol_limit())?.hosts);
        *slot = Some((fingerprint, Arc::clone(&hosts)));
        Ok(hosts)
    }
}
