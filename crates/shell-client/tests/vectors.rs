//! The shared ADR-0018 test vectors (`docs/vectors/local-channel-handshake.json`): every MAC
//! is recomputed from the inputs with the crate's `compute_mac`, and cross-checked a second
//! time by hand-building the HMAC input byte for byte from the ADR text (`T || role || H ||
//! B || C`, written out literally below) — never through the implementation's helper. Every
//! negative vector is recomputed as the flaw it names and must be refused by a verifier that
//! holds the vector's secret. The TypeScript bridge suite runs the same fixture.

use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gentle_remote_shell_client::{DOMAIN, MAC_BYTES, compute_mac};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

fn fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/vectors/local-channel-handshake.json");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn bytes32(vector: &Value, field: &str) -> [u8; MAC_BYTES] {
    let text = vector[field].as_str().unwrap_or_else(|| panic!("{field}"));
    let decoded = URL_SAFE_NO_PAD
        .decode(text)
        .unwrap_or_else(|e| panic!("{field} is not base64url: {e}"));
    decoded
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("{field} is not 32 bytes: {}", v.len()))
}

/// The verifier the ADR describes: decode exactly 32 base64url bytes, then compare in
/// constant time against the honest MAC for this position.
fn verifies(
    secret: &[u8; 32],
    role: &str,
    host: &[u8; 32],
    bridge: &[u8; 32],
    channel: &str,
    presented: &str,
) -> bool {
    let Ok(presented) = URL_SAFE_NO_PAD.decode(presented) else {
        return false;
    };
    let Ok(presented) = <[u8; MAC_BYTES]>::try_from(presented.as_slice()) else {
        return false;
    };
    let expected = compute_mac(secret, role.as_bytes(), host, bridge, channel);
    bool::from(expected.ct_eq(&presented))
}

/// Hand-built from the ADR text, independent of `compute_mac`: the domain tag, the role,
/// both nonces and the channel, concatenated with no separators.
fn hand_built_mac(
    secret: &[u8; 32],
    role: &str,
    host: &[u8; 32],
    bridge: &[u8; 32],
    channel: &str,
) -> [u8; MAC_BYTES] {
    let mut input = Vec::new();
    input.extend_from_slice(b"gentle-remote/v1/local-channel"); // T, the ADR's exact domain tag
    input.extend_from_slice(match role {
        "host" => b"host".as_slice(),
        "bridge" => b"bridge".as_slice(),
        other => panic!("the ADR names only host and bridge, not {other}"),
    });
    input.extend_from_slice(host); // H
    input.extend_from_slice(bridge); // B
    input.extend_from_slice(channel.as_bytes()); // C
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_slice())
        .expect("hmac accepts any key length");
    Mac::update(&mut mac, &input);
    mac.finalize().into_bytes().into()
}

#[test]
fn the_windows_pipe_hash_claim_of_the_fixture_holds() {
    let fixture = fixture();
    let pipe = fixture["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .map(|v| v["channel"].as_str().expect("channel"))
        .find(|c| c.starts_with("\\\\.\\pipe\\gentle-remote-"))
        .expect("a windows pipe vector");
    // The ADR-0018 Decision 3 derivation the fixture documents: <u> is the first 12 hex
    // characters of SHA-256 over the profile path.
    let hex: String = Sha256::digest(b"C:\\Users\\alicia")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let expected = format!("\\\\.\\pipe\\gentle-remote-{}-s-0123456789ab", &hex[..12]);
    assert_eq!(pipe, expected);
}

#[test]
fn every_vector_recomputes_and_the_hand_built_cross_check_agrees() {
    let fixture = fixture();
    assert_eq!(fixture["domain"].as_str().map(str::as_bytes), Some(DOMAIN));
    for vector in fixture["vectors"].as_array().expect("vectors") {
        let name = vector["name"].as_str().expect("name");
        let secret = bytes32(vector, "secret");
        let host = bytes32(vector, "hostNonce");
        let bridge = bytes32(vector, "bridgeNonce");
        let channel = vector["channel"].as_str().expect("channel");
        let expect = vector["expect"].as_str().expect("expect");
        let role = vector["position"].as_str().unwrap_or("bridge");
        assert_eq!(
            vector["covers"].as_str().map(str::is_empty),
            Some(false),
            "{name}: every vector names the ADR section it exercises"
        );
        match expect {
            "accept" => {
                for (field, role) in [("bridgeMac", "bridge"), ("hostMac", "host")] {
                    let expected = vector[field].as_str().expect(field);
                    assert_eq!(
                        URL_SAFE_NO_PAD.encode(compute_mac(
                            &secret,
                            role.as_bytes(),
                            &host,
                            &bridge,
                            channel
                        )),
                        expected,
                        "{name}/{field}: the crate's compute_mac reproduces the fixture"
                    );
                    assert_eq!(
                        URL_SAFE_NO_PAD
                            .encode(hand_built_mac(&secret, role, &host, &bridge, channel)),
                        expected,
                        "{name}/{field}: the hand-built HMAC input reproduces the fixture"
                    );
                }
            }
            "reject" => {
                let flaw = vector["flaw"].as_str().expect("flaw");
                let presented = vector["presentedMac"].as_str().expect("presentedMac");
                let honest = URL_SAFE_NO_PAD.encode(compute_mac(
                    &secret,
                    role.as_bytes(),
                    &host,
                    &bridge,
                    channel,
                ));
                assert!(
                    !verifies(&secret, role, &host, &bridge, channel, presented),
                    "{name}: the flawed proof is refused"
                );
                match flaw {
                    "wrong-secret" => {
                        let other = bytes32(vector, "presentedSecret");
                        assert_eq!(
                            URL_SAFE_NO_PAD.encode(compute_mac(
                                &other,
                                role.as_bytes(),
                                &host,
                                &bridge,
                                channel
                            )),
                            presented,
                            "{name}: the flaw is recomputed exactly"
                        );
                    }
                    "swapped-nonces" => {
                        assert_eq!(
                            URL_SAFE_NO_PAD.encode(compute_mac(
                                &secret,
                                role.as_bytes(),
                                &bridge,
                                &host,
                                channel
                            )),
                            presented,
                            "{name}: the flaw is recomputed exactly"
                        );
                    }
                    "wrong-channel" => {
                        let other = vector["presentedChannel"]
                            .as_str()
                            .expect("presentedChannel");
                        assert_eq!(
                            URL_SAFE_NO_PAD.encode(compute_mac(
                                &secret,
                                role.as_bytes(),
                                &host,
                                &bridge,
                                other
                            )),
                            presented,
                            "{name}: the flaw is recomputed exactly"
                        );
                    }
                    "wrong-role" => {
                        let other = vector["presentedRole"].as_str().expect("presentedRole");
                        assert_eq!(
                            URL_SAFE_NO_PAD.encode(compute_mac(
                                &secret,
                                other.as_bytes(),
                                &host,
                                &bridge,
                                channel
                            )),
                            presented,
                            "{name}: the flaw is recomputed exactly"
                        );
                        assert_ne!(other, role);
                    }
                    "truncated-mac" => {
                        assert_eq!(
                            presented,
                            &honest[..honest.len() - 1],
                            "{name}: the honest MAC minus its last character"
                        );
                        assert!(
                            URL_SAFE_NO_PAD
                                .decode(presented)
                                .map(|v| v.len() != MAC_BYTES)
                                .unwrap_or(true),
                            "{name}: it is not a 32-byte value"
                        );
                    }
                    "invalid-mac" => {
                        assert!(
                            presented
                                .chars()
                                .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_'),
                            "{name}: a character outside base64url"
                        );
                        assert!(
                            URL_SAFE_NO_PAD.decode(presented).is_err()
                                || URL_SAFE_NO_PAD
                                    .decode(presented)
                                    .map(|v| v.len() != MAC_BYTES)
                                    .unwrap_or(true),
                            "{name}: decoding it must fail"
                        );
                    }
                    other => panic!("{name}: unknown flaw {other}"),
                }
            }
            other => panic!("{name}: unknown expect {other}"),
        }
    }
}
