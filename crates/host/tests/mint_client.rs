//! The host's signed mint request against the issuer's shared vector and its real verifier
//! (ADR-0025, T46b2).
#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_host::{
    mint_client::{PATH, canonical_message, sign_request},
    mint_key::{MintKey, keyid_of},
};
use gentle_remote_issuer::{
    EnrolStatus, Enrolment,
    mint_auth::{self, MintError, MintGate, SignedHeaders},
};
use serde_json::Value;

const VECTOR: &str = include_str!("../../issuer/tests/vectors/mint-request.json");

fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

/// The vector's fixed key, loaded through the credential file format.
fn vector_key(dir: &std::path::Path) -> MintKey {
    let secret = hex::decode(vector()["secret_hex"].as_str().unwrap()).unwrap();
    let path = dir.join("vector-key");
    let mut bytes = vec![1];
    bytes.extend(secret);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    MintKey::load(&path).unwrap()
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap().to_owned()
}

#[test]
fn the_host_reproduces_the_shared_vector_byte_for_byte() {
    let v = vector();
    let dir = tempfile::tempdir().unwrap();
    let key = vector_key(dir.path());
    assert_eq!(key.pubkey_b64u(), text(&v, "pubkey"));
    assert_eq!(key.keyid(), text(&v, "keyid"));
    assert_eq!(
        keyid_of(&URL_SAFE_NO_PAD.decode(text(&v, "pubkey")).unwrap()),
        text(&v, "keyid")
    );
    let body = hex::decode(text(&v, "body_hex")).unwrap();
    let nonce = hex::decode(text(&v, "nonce_hex")).unwrap();
    let timestamp = v["timestamp"].as_u64().unwrap();
    assert_eq!(
        hex::encode(canonical_message(
            &text(&v, "keyid"),
            timestamp,
            &nonce,
            &body
        )),
        text(&v, "canonical_hex")
    );
    // The request carries an empty body; the vector's body is hashed all the same, so check the
    // vector's own message signs to the vector's signature.
    let message = hex::decode(text(&v, "canonical_hex")).unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(key.sign(&message)),
        text(&v, "signature")
    );
    assert_eq!(text(&v, "nonce"), URL_SAFE_NO_PAD.encode(&nonce));
}

#[test]
fn the_path_is_the_one_the_protocol_fixes() {
    assert_eq!(PATH, "/v1/issuer/mint");
}

fn enrolment(key: &MintKey) -> Enrolment {
    Enrolment {
        keyid: key.keyid(),
        pubkey: key.pubkey_b64u(),
        sub: "alice".into(),
        prof: "p1".into(),
        org: None,
        relay_host_id: "host-1".into(),
        status: EnrolStatus::Active,
        revoked_at: None,
        created: 1,
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn the_issuers_own_gate_admits_a_host_request_once() {
    let dir = tempfile::tempdir().unwrap();
    let key = vector_key(dir.path());
    let enrolments = [enrolment(&key)];
    let request = sign_request(&key, now(), &[9; 16]);
    let headers = SignedHeaders::parse(
        &request.keyid,
        &request.timestamp,
        &request.nonce,
        &request.signature,
    )
    .unwrap();
    let mut gate = MintGate::new();
    let admitted = gate.admit(&headers, b"", &enrolments).unwrap();
    assert_eq!(admitted.relay_host_id, "host-1");
    // The same request again is a replay.
    assert_eq!(
        gate.admit(&headers, b"", &enrolments).unwrap_err(),
        MintError::Unauthorized
    );
}

#[test]
fn the_issuer_refuses_what_the_host_did_not_sign() {
    let dir = tempfile::tempdir().unwrap();
    let key = vector_key(dir.path());
    let enrolments = [enrolment(&key)];
    let request = sign_request(&key, now(), &[9; 16]);
    let parse = |r: &gentle_remote_host::mint_client::SignedRequest| {
        SignedHeaders::parse(&r.keyid, &r.timestamp, &r.nonce, &r.signature).unwrap()
    };
    // Another timestamp or nonce under the same signature.
    let mut other = request.clone();
    other.timestamp = (now() + 1).to_string();
    assert!(mint_auth::authenticate(&parse(&other), b"", &enrolments, now()).is_err());
    let mut other = request.clone();
    other.nonce = URL_SAFE_NO_PAD.encode([1; 16]);
    assert!(mint_auth::authenticate(&parse(&other), b"", &enrolments, now()).is_err());
    // A body the host never sent.
    assert!(mint_auth::authenticate(&parse(&request), b"x", &enrolments, now()).is_err());
    // A request older than the skew window.
    let stale = sign_request(&key, now() - 61, &[9; 16]);
    assert!(mint_auth::authenticate(&parse(&stale), b"", &enrolments, now()).is_err());
    // The right one passes.
    assert!(mint_auth::authenticate(&parse(&request), b"", &enrolments, now()).is_ok());
}

#[test]
fn a_request_has_the_shape_the_issuer_parses() {
    let dir = tempfile::tempdir().unwrap();
    let key = vector_key(dir.path());
    let r = sign_request(&key, 1_700_000_000, &[0; 16]);
    assert_eq!(r.keyid, key.keyid());
    assert_eq!(r.timestamp, "1700000000");
    assert_eq!(URL_SAFE_NO_PAD.decode(&r.nonce).unwrap(), [0; 16]);
    assert_eq!(URL_SAFE_NO_PAD.decode(&r.signature).unwrap().len(), 64);
}
