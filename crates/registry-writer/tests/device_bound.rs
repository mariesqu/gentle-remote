//! The device-count bound (`MAX_DEVICES`) and the decode count check.

use gentle_remote_host_signer::{Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry_writer::{Device, DeviceList, LIST_TAG, MAX_DEVICES, WriterError};
use sha2::{Digest, Sha256};

fn device(n: u32) -> Device {
    let mut b = [0u8; 32];
    b[28..].copy_from_slice(&n.to_be_bytes());
    let key = SoftwareSigner::from_secret_bytes(&b).unwrap().public_key();
    Device::new(
        TrustedDevice {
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
    assert_eq!(DeviceList::decode(&list.encode()).unwrap(), list);
    let e = DeviceList::new(devices(MAX_DEVICES + 1)).unwrap_err();
    assert!(is_bad(&e), "{e:?}");
}

#[test]
fn decode_refuses_a_canonical_looking_list_over_the_bound() {
    // 1025 entries, each taken from a one-device encoding, sorted by key hash.
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = devices(MAX_DEVICES + 1)
        .into_iter()
        .map(|d| {
            let one = DeviceList::new(vec![d.clone()]).unwrap().encode();
            let sort = Sha256::digest(d.device().approval_key.as_bytes()).to_vec();
            (sort, one[LIST_TAG.len() + 4..].to_vec())
        })
        .collect();
    entries.sort();
    let mut bytes = LIST_TAG.to_vec();
    bytes.extend_from_slice(&u32::try_from(MAX_DEVICES + 1).unwrap().to_be_bytes());
    for (_, e) in entries {
        bytes.extend_from_slice(&e);
    }
    let e = DeviceList::decode(&bytes).unwrap_err();
    assert!(is_bad(&e), "{e:?}");
}

#[test]
fn decode_refuses_a_huge_count_without_reserving_for_it() {
    let mut bytes = LIST_TAG.to_vec();
    bytes.extend_from_slice(&u32::MAX.to_be_bytes());
    bytes.extend_from_slice(&[0u8; 100]);
    let e = DeviceList::decode(&bytes).unwrap_err();
    assert!(is_bad(&e), "{e:?}");
}
