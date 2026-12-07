//! The device-count bound (`MAX_DEVICES`) and the decode count check.

#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_signer::{Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry_writer::{
    Change, Device, DeviceList, LIST_TAG, MAX_DEVICES, RegistryWriter, WriterError,
};
use sha2::{Digest, Sha256};
use std::cell::Cell;

/// A software signer that counts sign calls.
struct Counting {
    inner: SoftwareSigner,
    calls: Cell<usize>,
}

impl Signer for Counting {
    fn public_key(&self) -> [u8; 65] {
        self.inner.public_key()
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], gentle_remote_host_signer::SignError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.sign(msg)
    }
}

fn device(n: u32) -> Device {
    let mut b = [0u8; 32];
    b[28..].copy_from_slice(&n.to_be_bytes());
    let key = SoftwareSigner::from_secret_bytes(&b).unwrap().public_key();
    Device::new(
        TrustedDevice {
            device_key: registry_keys::device_key(&key),
            approval_key: ApprovalKey::from_sec1(&key).unwrap(),
            claimed_level: ClaimedSecurityLevel::StrongBox,
            label: DeviceLabel::new("d").unwrap(),
            attestation_verified: true,
        },
        vec![],
    )
    .unwrap()
}

fn devices(count: usize) -> Vec<Device> {
    (1..=count as u32).map(device).collect()
}

fn is_bad(e: &WriterError) -> bool {
    matches!(e, WriterError::BadList(_))
}

#[test]
fn max_devices_is_1024() {
    assert_eq!(MAX_DEVICES, 1024);
}

#[test]
fn a_list_of_exactly_max_devices_round_trips_and_one_more_is_refused() {
    let list = DeviceList::new(devices(MAX_DEVICES)).unwrap();
    assert_eq!(list.devices().len(), MAX_DEVICES);
    assert_eq!(list.encode().len(), LIST_TAG.len() + 4 + 163 * MAX_DEVICES);
    assert_eq!(DeviceList::decode(&list.encode()).unwrap(), list);
    let e = DeviceList::new(devices(MAX_DEVICES + 1)).unwrap_err();
    assert!(is_bad(&e), "{e:?}");
}

#[test]
fn device_key_round_trips_and_changes_the_digest() {
    let list = DeviceList::new(vec![device(1)]).unwrap();
    let bytes = list.encode();
    let decoded = DeviceList::decode(&bytes).unwrap();
    assert_eq!(decoded, list);
    assert_eq!(decoded.digest(), list.digest());

    let mut truncated = bytes.clone();
    truncated.pop();
    assert!(is_bad(&DeviceList::decode(&truncated).unwrap_err()));
    let mut changed_bytes = list.encode();
    let end = changed_bytes.len();
    let replacement = device(2).device().device_key;
    changed_bytes[end - replacement.as_bytes().len()..].copy_from_slice(replacement.as_bytes());
    let changed = DeviceList::decode(&changed_bytes).unwrap();
    assert_eq!(
        changed.devices()[0].device().approval_key,
        list.devices()[0].device().approval_key
    );
    assert_ne!(changed.digest(), list.digest());
}

/// Hand-assembled canonical bytes for `count` devices (header count written to match):
/// each entry is taken from a one-device encoding, sorted by key hash.
fn assemble(count: usize) -> Vec<u8> {
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = devices(count)
        .into_iter()
        .map(|d| {
            let one = DeviceList::new(vec![d.clone()]).unwrap().encode();
            let sort = Sha256::digest(d.device().approval_key.as_bytes()).to_vec();
            (sort, one[LIST_TAG.len() + 4..].to_vec())
        })
        .collect();
    entries.sort();
    let mut bytes = LIST_TAG.to_vec();
    bytes.extend_from_slice(&u32::try_from(count).unwrap().to_be_bytes());
    for (_, e) in entries {
        bytes.extend_from_slice(&e);
    }
    bytes
}

#[test]
fn decode_accepts_the_hand_assembled_list_at_the_bound_and_refuses_one_over() {
    // Control: the same construction with exactly MAX_DEVICES entries decodes.
    let ok = DeviceList::decode(&assemble(MAX_DEVICES)).unwrap();
    assert_eq!(ok.devices().len(), MAX_DEVICES);
    let e = DeviceList::decode(&assemble(MAX_DEVICES + 1)).unwrap_err();
    assert!(is_bad(&e), "{e:?}");
}

#[test]
fn pair_at_the_bound_is_refused_before_signing_and_the_file_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let signer = Counting {
        inner: SoftwareSigner::generate(),
        calls: Cell::new(0),
    };
    // A full list at genesis is the fast way to a registry with exactly MAX_DEVICES devices.
    let full = DeviceList::new(devices(MAX_DEVICES)).unwrap();
    let (mut w, _) = RegistryWriter::create(&path, &signer, full).unwrap();
    assert_eq!(w.devices().devices().len(), MAX_DEVICES);
    let before = std::fs::read(&path).unwrap();
    let calls = signer.calls.get();
    let e = w
        .apply(Change::Pair(device(
            u32::try_from(MAX_DEVICES).unwrap() + 1,
        )))
        .unwrap_err();
    assert!(is_bad(&e), "{e:?}");
    assert_eq!(
        signer.calls.get(),
        calls,
        "refused before the signer is asked"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(w.devices().devices().len(), MAX_DEVICES);
}

#[test]
fn decode_refuses_a_huge_count_with_too_little_input_for_it() {
    let mut bytes = LIST_TAG.to_vec();
    bytes.extend_from_slice(&u32::MAX.to_be_bytes());
    bytes.extend_from_slice(&[0u8; 100]);
    let e = DeviceList::decode(&bytes).unwrap_err();
    assert!(is_bad(&e), "{e:?}");
}
