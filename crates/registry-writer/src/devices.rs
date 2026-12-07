//! The device list and its canonical (host-internal) encoding, the preimage of the registry
//! record's devices digest. Single source of truth; documented in ADR-0017.
//!
//! ```text
//! devices_digest = SHA-256( LIST_TAG || u32 BE count || entries )
//! entry = approval key (65, SEC1) || level u8 (1 TrustedEnvironment, 2 StrongBox)
//!       || attestation_verified u8 (0 or 1) || label len u16 BE || label UTF-8 (<= 256 bytes)
//!       || allowlist count u16 BE || { name len u8 || name ASCII [a-z0-9._-], 1..=64 }
//!       || canonical P-256 SPKI (91 bytes)
//! ```
//!
//! Entries are sorted ascending by SHA-256 of the approval key and keys are unique; allowlist
//! names are sorted ascending and unique. `decode` accepts only that canonical form, so one
//! list has exactly one encoding. A revoked device is simply absent.

use crate::WriterError;
use gentle_remote_e2ee::{DEVICE_SPKI_LEN, DeviceKey};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Domain-separation tag, the first bytes of the digest preimage.
pub const LIST_TAG: &[u8] = b"gentle-remote/v2/devices-list";
/// Most allowlist names one device may have.
pub const MAX_ALLOWLIST_ENTRIES: usize = 256;
/// Most devices one list may hold.
///
/// The bound is part of registry format v2 from the start: no registry file has ever shipped
/// without it (the format is new and unreleased), so no migration exists or is needed. Raising
/// it later is a new format version, not a change to v2.
pub const MAX_DEVICES: usize = 1024;
/// Longest stored label (64 characters of at most 4 bytes).
pub const MAX_LABEL_BYTES: usize = 256;
const MAX_NAME_BYTES: usize = 64;
/// Smallest entry has a one-byte label and no allowlist names.
const MIN_ENTRY: usize = 65 + 1 + 1 + 2 + 1 + 2 + DEVICE_SPKI_LEN;

/// One paired device and the methods it may call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    device: TrustedDevice,
    /// Sorted ascending, unique, every name valid.
    allowlist: Vec<String>,
}

/// Sort and validate an allowlist: 1..=64 bytes of `[a-z0-9._-]`, unique, bounded count.
pub(crate) fn canonical_allowlist(mut names: Vec<String>) -> Result<Vec<String>, WriterError> {
    let ok = |n: &String| {
        (1..=MAX_NAME_BYTES).contains(&n.len())
            && n.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    };
    if names.len() > MAX_ALLOWLIST_ENTRIES || !names.iter().all(ok) {
        return Err(WriterError::BadList("invalid allowlist name or count"));
    }
    names.sort();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return Err(WriterError::BadList("duplicate allowlist name"));
    }
    Ok(names)
}

impl Device {
    /// The only constructor: validates the label and the allowlist (sorted into canonical
    /// order), so every `Device` encodes within the documented bounds.
    pub fn new(device: TrustedDevice, allowlist: Vec<String>) -> Result<Self, WriterError> {
        if !device.attestation_verified {
            return Err(WriterError::BadList("device attestation is unverified"));
        }
        Self::new_structural(device, allowlist)
    }

    #[cfg(feature = "test-support")]
    pub fn new_fixture(device: TrustedDevice, allowlist: Vec<String>) -> Result<Self, WriterError> {
        Self::new_structural(device, allowlist)
    }

    fn new_structural(device: TrustedDevice, allowlist: Vec<String>) -> Result<Self, WriterError> {
        let len = device.label.as_str().len();
        if !(1..=MAX_LABEL_BYTES).contains(&len) {
            return Err(WriterError::BadList("label length out of range"));
        }
        Ok(Self {
            device,
            allowlist: canonical_allowlist(allowlist)?,
        })
    }

    pub fn device(&self) -> &TrustedDevice {
        &self.device
    }

    /// Sorted ascending, unique.
    pub fn allowlist(&self) -> &[String] {
        &self.allowlist
    }

    /// The same device with `allowlist` (validated and sorted) in place of the current one.
    pub(crate) fn with_allowlist(&self, allowlist: Vec<String>) -> Result<Self, WriterError> {
        Self::new_structural(self.device.clone(), allowlist)
    }

    /// Re-check the invariants `new` enforces (cheap; defence in depth for `DeviceList::new`).
    fn validate(&self) -> Result<(), WriterError> {
        Self::new_structural(self.device.clone(), self.allowlist.clone()).and_then(|d| {
            (d.allowlist == self.allowlist)
                .then_some(())
                .ok_or(WriterError::BadList("allowlist not canonical"))
        })
    }

    fn sort_key(&self) -> [u8; 32] {
        Sha256::digest(self.device.approval_key.as_bytes()).into()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        let d = &self.device;
        out.extend_from_slice(d.approval_key.as_bytes());
        out.push(match d.claimed_level {
            ClaimedSecurityLevel::TrustedEnvironment => 1,
            ClaimedSecurityLevel::StrongBox => 2,
        });
        out.push(u8::from(d.attestation_verified));
        let label = d.label.as_str().as_bytes();
        // `Device::new` bounds the label to 256 bytes, the allowlist to 256 names of at most
        // 64 bytes, so these conversions cannot fail.
        let label_len = u16::try_from(label.len()).expect("label length validated");
        out.extend_from_slice(&label_len.to_be_bytes());
        out.extend_from_slice(label);
        let count = u16::try_from(self.allowlist.len()).expect("allowlist count validated");
        out.extend_from_slice(&count.to_be_bytes());
        for name in &self.allowlist {
            out.push(u8::try_from(name.len()).expect("name length validated"));
            out.extend_from_slice(name.as_bytes());
        }
        out.extend_from_slice(d.device_key.as_bytes());
    }
}

/// The paired devices, sorted by key fingerprint, keys unique.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceList(Vec<Device>);

impl DeviceList {
    /// Validates and sorts devices; duplicate approval or connection keys are refused.
    pub fn new(devices: Vec<Device>) -> Result<Self, WriterError> {
        let list = Self::new_structural(devices)?;
        list.require_attested()?;
        Ok(list)
    }

    pub(crate) fn require_attested(&self) -> Result<(), WriterError> {
        if self.0.iter().any(|d| !d.device.attestation_verified) {
            return Err(WriterError::BadList("device attestation is unverified"));
        }
        Ok(())
    }

    pub(crate) fn new_structural(mut devices: Vec<Device>) -> Result<Self, WriterError> {
        if devices.len() > MAX_DEVICES {
            return Err(WriterError::BadList("too many devices"));
        }
        for d in &devices {
            d.validate()?;
        }
        devices.sort_by_key(Device::sort_key);
        if devices
            .windows(2)
            .any(|w| w[0].sort_key() == w[1].sort_key())
        {
            return Err(WriterError::DuplicateDevice);
        }
        Self::with_unique_connection_keys(devices)
    }

    fn with_unique_connection_keys(devices: Vec<Device>) -> Result<Self, WriterError> {
        let mut keys = BTreeSet::new();
        if devices.iter().any(|d| !keys.insert(d.device().device_key)) {
            return Err(WriterError::DuplicateDevice);
        }
        Ok(Self(devices))
    }

    pub fn devices(&self) -> &[Device] {
        &self.0
    }

    pub fn get(&self, key: &ApprovalKey) -> Option<&Device> {
        self.0.iter().find(|d| d.device().approval_key == *key)
    }

    /// The canonical bytes the devices digest covers.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = LIST_TAG.to_vec();
        // `new` and `decode` bound the count to `MAX_DEVICES`, so this cannot fail.
        let count = u32::try_from(self.0.len()).expect("device count validated");
        out.extend_from_slice(&count.to_be_bytes());
        for d in &self.0 {
            d.encode_into(&mut out);
        }
        out
    }

    /// The registry record's devices digest: SHA-256 of [`DeviceList::encode`].
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// Strict inverse of [`DeviceList::encode`]; anything not canonical is refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, WriterError> {
        let list = Self::decode_structural(bytes)?;
        list.require_attested()?;
        Ok(list)
    }

    pub(crate) fn decode_structural(bytes: &[u8]) -> Result<Self, WriterError> {
        const BAD: WriterError = WriterError::BadList("not the canonical encoding");
        let mut r = Reader(bytes);
        if r.take(LIST_TAG.len())? != LIST_TAG {
            return Err(BAD);
        }
        let count = u32::from_be_bytes(r.array()?) as usize;
        // Defence in depth: the count cap and exact reads enforce the bounds.
        let possible = r.0.len() / MIN_ENTRY;
        if count > MAX_DEVICES || count > possible {
            return Err(BAD);
        }
        let mut devices: Vec<Device> = Vec::with_capacity(count.min(possible));
        for _ in 0..count {
            let key = ApprovalKey::from_sec1(r.take(65)?).map_err(|_| BAD)?;
            let claimed_level = match r.byte()? {
                1 => ClaimedSecurityLevel::TrustedEnvironment,
                2 => ClaimedSecurityLevel::StrongBox,
                _ => return Err(BAD),
            };
            let attestation_verified = match r.byte()? {
                0 => false,
                1 => true,
                _ => return Err(BAD),
            };
            let len = usize::from(u16::from_be_bytes(r.array()?));
            if len > MAX_LABEL_BYTES {
                return Err(BAD);
            }
            let text = std::str::from_utf8(r.take(len)?).map_err(|_| BAD)?;
            let label = DeviceLabel::new(text).map_err(|_| BAD)?;
            if label.as_str() != text {
                return Err(BAD);
            }
            let n = usize::from(u16::from_be_bytes(r.array()?));
            if n > MAX_ALLOWLIST_ENTRIES {
                return Err(BAD);
            }
            let mut names = Vec::with_capacity(n);
            for _ in 0..n {
                let l = usize::from(r.byte()?);
                names.push(String::from_utf8(r.take(l)?.to_vec()).map_err(|_| BAD)?);
            }
            // Structural decode only: registry loading verifies the signed digest before use.
            let device_key = DeviceKey::from_spki(r.take(DEVICE_SPKI_LEN)?).map_err(|_| BAD)?;
            let device = Device::new_structural(
                TrustedDevice {
                    device_key,
                    approval_key: key,
                    claimed_level,
                    label,
                    attestation_verified,
                },
                names.clone(),
            )?;
            if device.allowlist != names
                || devices
                    .last()
                    .is_some_and(|p| p.sort_key() >= device.sort_key())
            {
                return Err(BAD);
            }
            devices.push(device);
        }
        if !r.0.is_empty() {
            return Err(BAD);
        }
        Self::with_unique_connection_keys(devices)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WriterError> {
        if self.0.len() < n {
            return Err(WriterError::BadList("not the canonical encoding"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WriterError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }

    fn byte(&mut self) -> Result<u8, WriterError> {
        Ok(self.take(1)?[0])
    }
}
