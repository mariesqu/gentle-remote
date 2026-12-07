//! Registry-only fixtures: wrap a test signer's uncompressed point in P-256 SPKI.
use gentle_remote_pairing::DeviceKey;

pub fn device_key(point: &[u8; 65]) -> DeviceKey {
    // DER headers and named-curve OIDs for the fixture point. The production
    // library validates the complete encoding and curve membership.
    let header = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    DeviceKey::from_spki(&[header.as_slice(), point].concat()).unwrap()
}
