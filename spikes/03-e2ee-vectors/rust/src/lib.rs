//! Throwaway spike: Rust reproduction of Orca E2EE v2 vectors. Test keys only.
use base64::{engine::general_purpose::STANDARD, Engine};
use crypto_secretbox::aead::{generic_array::GenericArray, AeadInPlace, KeyInit};
use crypto_secretbox::XSalsa20Poly1305;
use hkdf::Hkdf;
use salsa20::cipher::consts::U10;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}
pub fn arr32(b: &[u8]) -> [u8; 32] {
    b.try_into().expect("32 bytes")
}
pub fn load(name: &str) -> Value {
    let p = format!("{}/../vectors/{}", env!("CARGO_MANIFEST_DIR"), name);
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// Standard padded base64, canonical (re-encode must equal input).
pub fn b64_canon(s: &str) -> Vec<u8> {
    let d = STANDARD.decode(s).expect("base64");
    assert_eq!(STANDARD.encode(&d), s, "non-canonical base64");
    d
}

/// nacl.box.before = HSalsa20(X25519(sk, pk), 0^16)
pub fn box_before(sk: &[u8; 32], pk: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let s = x25519_dalek::StaticSecret::from(*sk);
    let raw = s.diffie_hellman(&x25519_dalek::PublicKey::from(*pk));
    let k = salsa20::hsalsa::<U10>(
        GenericArray::from_slice(raw.as_bytes()),
        &GenericArray::default(),
    );
    (*raw.as_bytes(), k.into())
}

// ---- length-prefixed field encoder -------------------------------------
pub fn u32be(n: u32) -> [u8; 4] {
    n.to_be_bytes()
}
pub fn field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(&u32be(name.len() as u32));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&u32be(value.len() as u32));
    out.extend_from_slice(value);
}

fn list_u32(v: &Value) -> Vec<u8> {
    let a = v.as_array().unwrap();
    let mut o = u32be(a.len() as u32).to_vec();
    for x in a {
        o.extend_from_slice(&u32be(x.as_u64().unwrap() as u32));
    }
    o
}
fn list_str(v: &Value) -> Vec<u8> {
    let a = v.as_array().unwrap();
    let mut o = u32be(a.len() as u32).to_vec();
    for x in a {
        let s = x.as_str().unwrap();
        o.extend_from_slice(&u32be(s.len() as u32));
        o.extend_from_slice(s.as_bytes());
    }
    o
}
fn ctx(out: &mut Vec<u8>, prefix: &str, c: &Value) {
    let s = |k: &str| c[k].as_str().unwrap().as_bytes().to_vec();
    field(out, &format!("{prefix}.context.protocol"), &s("protocol"));
    field(out, &format!("{prefix}.context.initiator"), &s("initiator"));
    field(out, &format!("{prefix}.context.responder"), &s("responder"));
    field(out, &format!("{prefix}.context.transport"), &s("transport"));
    // direct transport: key absent -> zero-length value
    let rid = c.get("relayHostId").and_then(|v| v.as_str()).unwrap_or("");
    field(out, &format!("{prefix}.context.relay-host-id"), rid.as_bytes());
}

/// Build the v2 transcript from the exact hello/ready JSON objects.
pub fn transcript(hello: &Value, ready: &Value) -> Vec<u8> {
    let mut t = Vec::new();
    field(&mut t, "domain", b"orca-mobile-e2ee/v2/transcript");
    let p = "mobile-to-desktop";
    field(&mut t, &format!("{p}.type"), hello["type"].as_str().unwrap().as_bytes());
    field(&mut t, &format!("{p}.version"), &u32be(hello["v"].as_u64().unwrap() as u32));
    field(&mut t, &format!("{p}.client-public-key"), &b64_canon(hello["clientPublicKeyB64"].as_str().unwrap()));
    field(&mut t, &format!("{p}.client-nonce"), &b64_canon(hello["clientNonceB64"].as_str().unwrap()));
    field(&mut t, &format!("{p}.capabilities.framing"), &list_u32(&hello["capabilities"]["framing"]));
    field(&mut t, &format!("{p}.capabilities.payload-kinds"), &list_str(&hello["capabilities"]["payloadKinds"]));
    ctx(&mut t, p, &hello["context"]);
    let p = "desktop-to-mobile";
    field(&mut t, &format!("{p}.type"), ready["type"].as_str().unwrap().as_bytes());
    field(&mut t, &format!("{p}.version"), &u32be(ready["v"].as_u64().unwrap() as u32));
    field(&mut t, &format!("{p}.desktop-public-key"), &b64_canon(ready["desktopPublicKeyB64"].as_str().unwrap()));
    field(&mut t, &format!("{p}.client-nonce-echo"), &b64_canon(ready["clientNonceB64"].as_str().unwrap()));
    field(&mut t, &format!("{p}.desktop-nonce"), &b64_canon(ready["desktopNonceB64"].as_str().unwrap()));
    field(&mut t, &format!("{p}.selection.framing"), &u32be(ready["selection"]["framing"].as_u64().unwrap() as u32));
    field(&mut t, &format!("{p}.selection.payload-kinds"), &list_str(&ready["selection"]["payloadKinds"]));
    ctx(&mut t, p, &ready["context"]);
    t
}

pub struct Schedule {
    pub salt: [u8; 32],
    pub info: Vec<u8>,
    pub okm: [u8; 96],
    pub m2d: [u8; 32],
    pub d2m: [u8; 32],
    pub sid: [u8; 32],
}

pub fn schedule(ikm: &[u8], cn: &[u8], dn: &[u8], thash: &[u8]) -> Schedule {
    let mut sh = Sha256::new();
    sh.update(b"orca-mobile-e2ee/v2/salt\0");
    sh.update(cn);
    sh.update(dn);
    let salt: [u8; 32] = sh.finalize().into();
    let mut info = b"orca-mobile-e2ee/v2/session\0".to_vec();
    info.extend_from_slice(thash);
    let mut okm = [0u8; 96];
    Hkdf::<Sha256>::new(Some(&salt), ikm).expand(&info, &mut okm).unwrap();
    Schedule {
        salt,
        info,
        okm,
        m2d: arr32(&okm[0..32]),
        d2m: arr32(&okm[32..64]),
        sid: arr32(&okm[64..96]),
    }
}

// ---- framing -----------------------------------------------------------
pub fn dir_byte(d: &str) -> u8 {
    match d {
        "mobile-to-desktop" => 0,
        "desktop-to-mobile" => 1,
        x => panic!("dir {x}"),
    }
}
pub fn kind_byte(k: &str) -> u8 {
    match k {
        "text" => 0,
        "binary" => 1,
        x => panic!("kind {x}"),
    }
}
pub fn header(sid: &[u8; 32], dir: u8, kind: u8, ctr: u64) -> Vec<u8> {
    let mut h = sid.to_vec();
    h.push(dir);
    h.push(kind);
    h.extend_from_slice(&ctr.to_be_bytes());
    h
}
pub fn nonce(sid: &[u8; 32], dir: u8, kind: u8, ctr: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..12].copy_from_slice(&sid[..12]);
    n[12] = 2;
    n[13] = dir;
    n[14] = kind;
    n[15] = 0;
    n[16..].copy_from_slice(&ctr.to_be_bytes());
    n
}

/// Returns (nonce, mac, ciphertext, frame = nonce||mac||ct).
pub fn seal(key: &[u8; 32], sid: &[u8; 32], dir: u8, kind: u8, ctr: u64, payload: &[u8]) -> ([u8; 24], [u8; 16], Vec<u8>, Vec<u8>) {
    let n = nonce(sid, dir, kind, ctr);
    let mut buf = header(sid, dir, kind, ctr);
    buf.extend_from_slice(payload);
    let c = XSalsa20Poly1305::new(GenericArray::from_slice(key));
    let tag = c.encrypt_in_place_detached(GenericArray::from_slice(&n), b"", &mut buf).unwrap();
    let mut frame = n.to_vec();
    frame.extend_from_slice(&tag);
    frame.extend_from_slice(&buf);
    (n, tag.into(), buf, frame)
}

/// Receiver: None = reject. Checks nonce and header before and after decrypt.
pub fn open(key: &[u8; 32], sid: &[u8; 32], dir: u8, kind: u8, expected_ctr: u64, frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < 24 + 16 + 42 {
        return None;
    }
    let want_n = nonce(sid, dir, kind, expected_ctr);
    if frame[..24] != want_n {
        return None;
    }
    let tag = GenericArray::from_slice(&frame[24..40]);
    let mut buf = frame[40..].to_vec();
    let c = XSalsa20Poly1305::new(GenericArray::from_slice(key));
    c.decrypt_in_place_detached(GenericArray::from_slice(&want_n), b"", &mut buf, tag).ok()?;
    let hd = header(sid, dir, kind, expected_ctr);
    if buf.len() < 42 || buf[..42] != hd[..] {
        return None;
    }
    Some(buf[42..].to_vec())
}
