use crypto_box::{aead::AeadInPlace, aead::generic_array::GenericArray, PublicKey, SalsaBox, SecretKey};
use e2ee_vectors_spike::*;
use ed25519_dalek::{Signer, SigningKey, Verifier};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn e2ee(file: &str) {
    let v = load(file);
    let i = &v["inputs"];
    let (hsk, hpk) = (arr32(&h(&i["hostSecretKeyHex"])), arr32(&h(&i["hostPublicKeyHex"])));
    let (csk, cpk) = (arr32(&h(&i["clientSecretKeyHex"])), arr32(&h(&i["clientPublicKeyHex"])));
    // public keys derive from secrets
    assert_eq!(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(hsk)).as_bytes(), &hpk);
    assert_eq!(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(csk)).as_bytes(), &cpk);
    // shared key, both sides, and relation to raw X25519
    let (raw, key) = box_before(&csk, &hpk);
    let (raw2, key2) = box_before(&hsk, &cpk);
    assert_eq!((raw, key), (raw2, key2));
    assert_eq!(hex::encode(raw), v["sharedSecret"]["x25519RawHex"].as_str().unwrap());
    assert_eq!(hex::encode(key), v["sharedSecret"]["deriveSharedKeyHex"].as_str().unwrap());
    assert_ne!(raw, key);
    // cross-check against crypto_box's own precompute: SalsaBox seal == secretbox with our key
    let sb = SalsaBox::new(&PublicKey::from(hpk), &SecretKey::from(csk));
    let n = [9u8; 24];
    let mut a = b"probe".to_vec();
    let t1 = sb.encrypt_in_place_detached(GenericArray::from_slice(&n), b"", &mut a).unwrap();
    let mut b = b"probe".to_vec();
    let t2 = crypto_secretbox::aead::AeadInPlace::encrypt_in_place_detached(
        &<crypto_secretbox::XSalsa20Poly1305 as crypto_secretbox::aead::KeyInit>::new(GenericArray::from_slice(&key)),
        GenericArray::from_slice(&n), b"", &mut b).unwrap();
    assert_eq!((a, t1), (b, t2));

    // transcript + hash
    let t = transcript(&v["messages"]["hello"], &v["messages"]["ready"]);
    assert_eq!(hex::encode(&t), v["transcript"]["hex"].as_str().unwrap());
    assert_eq!(t.len() as u64, v["transcript"]["length"].as_u64().unwrap());
    let th: [u8; 32] = Sha256::digest(&t).into();
    assert_eq!(hex::encode(th), v["transcript"]["sha256Hex"].as_str().unwrap());
    // hello/ready JSON strings parse to the same objects
    let hj: Value = serde_json::from_str(v["messages"]["helloJson"].as_str().unwrap()).unwrap();
    assert_eq!(hj, v["messages"]["hello"]);

    // key schedule
    let s = schedule(&key, &h(&i["clientNonceHex"]), &h(&i["desktopNonceHex"]), &th);
    let ks = &v["keySchedule"];
    assert_eq!(hex::encode(s.salt), ks["saltHex"].as_str().unwrap());
    assert_eq!(hex::encode(&s.info), ks["infoHex"].as_str().unwrap());
    assert_eq!(hex::encode(s.okm), ks["okm96Hex"].as_str().unwrap());
    assert_eq!(hex::encode(s.m2d), ks["mobileToDesktopKeyHex"].as_str().unwrap());
    assert_eq!(hex::encode(s.d2m), ks["desktopToMobileKeyHex"].as_str().unwrap());
    assert_eq!(hex::encode(s.sid), ks["sessionIdHex"].as_str().unwrap());

    // frames: every counter and direction
    let key_for = |d: &str| if d == "mobile-to-desktop" { s.m2d } else { s.d2m };
    let frames = v["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 6);
    let mut next = [0u64; 2];
    for f in frames {
        let d = f["direction"].as_str().unwrap();
        let (db, kb) = (dir_byte(d), kind_byte(f["payloadKind"].as_str().unwrap()));
        let ctr = f["counter"].as_u64().unwrap();
        assert_eq!(ctr, next[db as usize]);
        next[db as usize] += 1;
        let payload = h(&f["payloadHex"]);
        assert_eq!(hex::encode(key_for(d)), f["keyHex"].as_str().unwrap());
        let (nn, mac, ct, frame) = seal(&key_for(d), &s.sid, db, kb, ctr, &payload);
        assert_eq!(hex::encode(header(&s.sid, db, kb, ctr)), f["plaintextHeaderHex"].as_str().unwrap());
        assert_eq!(hex::encode(nn), f["nonceHex"].as_str().unwrap());
        assert_eq!(hex::encode(mac), f["macHex"].as_str().unwrap());
        assert_eq!(hex::encode(&ct), f["ciphertextHex"].as_str().unwrap());
        assert_eq!(hex::encode(&frame), f["frameHex"].as_str().unwrap());
        if let Some(w) = f.get("wireTextBase64").and_then(|x| x.as_str()) {
            use base64::Engine;
            assert_eq!(base64::engine::general_purpose::STANDARD.encode(&frame), w);
        }
        // receiver accepts it and recovers the payload
        assert_eq!(open(&key_for(d), &s.sid, db, kb, ctr, &frame), Some(payload));
    }

    // rejections
    let rej = v["rejections"].as_array().unwrap();
    assert_eq!(rej.len(), 7);
    for r in rej {
        assert_eq!(r["expected"], "reject");
        let d = r["direction"].as_str().unwrap();
        let out = open(&key_for(d), &s.sid, dir_byte(d), kind_byte(r["payloadKind"].as_str().unwrap()),
            r["expectedCounter"].as_u64().unwrap(), &h(&r["frameHex"]));
        assert!(out.is_none(), "not rejected: {}", r["name"]);
    }
    assert!(rej[0]["name"].as_str().unwrap().starts_with("out-of-order"));
}

#[test]
fn e2ee_v2_relay() {
    e2ee("e2ee-v2-relay.json");
}

#[test]
fn e2ee_v2_direct() {
    let v = load("e2ee-v2-direct.json");
    assert!(v["inputs"]["relayHostId"].is_null());
    assert!(v["messages"]["hello"]["context"].get("relayHostId").is_none());
    e2ee("e2ee-v2-direct.json");
}

#[test]
fn device_proofs() {
    let v = load("device-proofs.json");
    let i = &v["inputs"];
    let th = h(&i["transcriptHashHex"]);
    // the proofs bind the relay case's transcript hash
    assert_eq!(th, h(&load("e2ee-v2-relay.json")["transcript"]["sha256Hex"]));
    let sk = SigningKey::from_bytes(&arr32(&h(&i["deviceSeedHex"])));
    assert_eq!(hex::encode(sk.verifying_key().to_bytes()), i["devicePublicKeyHex"].as_str().unwrap());
    assert_eq!(hex::encode(sk.to_keypair_bytes()), i["deviceSecretKey64Hex"].as_str().unwrap());
    let vk = sk.verifying_key();
    let msg = |p: &str| {
        let mut m = b"orca-device-proof/v1\0".to_vec();
        m.extend_from_slice(p.as_bytes());
        m.push(0);
        m.extend_from_slice(&th);
        m
    };
    let proofs = v["proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), 4);
    for p in proofs {
        let purpose = p["purpose"].as_str().unwrap();
        let m = msg(purpose);
        assert_eq!(hex::encode(&m), p["messageHex"].as_str().unwrap());
        let sig = sk.sign(&m);
        assert_eq!(hex::encode(sig.to_bytes()), p["signatureHex"].as_str().unwrap());
        use base64::Engine;
        assert_eq!(base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()), p["signatureBase64"].as_str().unwrap());
        // verify the vector's signature, and that another purpose fails
        let vs = ed25519_dalek::Signature::from_slice(&h(&p["signatureHex"])).unwrap();
        vk.verify(&m, &vs).unwrap();
        assert!(vk.verify(&msg("other"), &vs).is_err());
    }
}

fn host_transcript(i: &Value, rpk: &[u8], nonce: &[u8], hpk: &[u8]) -> Vec<u8> {
    let s = |k: &str| i[k].as_str().unwrap().as_bytes().to_vec();
    let mut t = Vec::new();
    field(&mut t, "protocol", b"orca-relay-host-proof/v1");
    field(&mut t, "version", &[1]);
    field(&mut t, "relayOrigin", &s("relayOrigin"));
    field(&mut t, "relayEphemeralPublicKey", rpk);
    field(&mut t, "challengeNonce", nonce);
    field(&mut t, "challengeId", &s("challengeId"));
    field(&mut t, "issuedAt", &i["issuedAt"].as_u64().unwrap().to_be_bytes());
    field(&mut t, "expiresAt", &i["expiresAt"].as_u64().unwrap().to_be_bytes());
    field(&mut t, "userId", &s("userId"));
    field(&mut t, "profileId", &s("profileId"));
    field(&mut t, "organizationId", &s("organizationId"));
    field(&mut t, "relayHostId", &s("relayHostId"));
    field(&mut t, "hostPublicKey", hpk);
    field(&mut t, "assignmentEpoch", &i["assignmentEpoch"].as_u64().unwrap().to_be_bytes());
    match i["previousGeneration"].as_u64() {
        Some(g) => field(&mut t, "previousGeneration", &g.to_be_bytes()),
        None => field(&mut t, "previousGeneration", &[]),
    }
    field(&mut t, "resumeRequested", &[i["resumeRequested"].as_bool().unwrap() as u8]);
    t
}

#[test]
fn relay_host_proof() {
    let v = load("relay-host-proof.json");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let i = &c["inputs"];
        let (hsk, hpk) = (arr32(&h(&i["hostSecretKeyHex"])), arr32(&h(&i["hostPublicKeyHex"])));
        let (rsk, rpk) = (arr32(&h(&i["relayEphemeralSecretKeyHex"])), arr32(&h(&i["relayEphemeralPublicKeyHex"])));
        assert_eq!(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(rsk)).as_bytes(), &rpk);
        let nonce = h(&i["challengeNonceHex"]);
        let secret = h(&i["challengeSecretHex"]);

        let t = host_transcript(i, &rpk, &nonce, &hpk);
        assert_eq!(hex::encode(&t), c["transcriptHex"].as_str().unwrap(), "{}", c["description"]);
        use base64::Engine;
        assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&t), c["transcriptBase64url"].as_str().unwrap());

        let mut pt = b"orca-relay-host-challenge/v1\0".to_vec();
        pt.extend_from_slice(&u32be(t.len() as u32));
        pt.extend_from_slice(&t);
        pt.extend_from_slice(&secret);
        assert_eq!(hex::encode(&pt), c["challengePlaintextHex"].as_str().unwrap());

        // relay side: seal with relay ephemeral sk -> host pk
        let relay_box = SalsaBox::new(&PublicKey::from(hpk), &SecretKey::from(rsk));
        let mut buf = pt.clone();
        let tag = relay_box.encrypt_in_place_detached(GenericArray::from_slice(&nonce), b"", &mut buf).unwrap();
        let mut ct = tag.to_vec();
        ct.extend_from_slice(&buf);
        assert_eq!(hex::encode(&ct), c["challengeBox"]["ciphertextHex"].as_str().unwrap());
        assert_eq!(STANDARD_B64.encode(&ct), c["challengeBox"]["ciphertextBase64"].as_str().unwrap());
        assert_eq!(STANDARD_B64.encode(&ct), c["hostChallengeMessage"]["ciphertextB64"].as_str().unwrap());
        assert_eq!(STANDARD_B64.encode(&nonce), c["hostChallengeMessage"]["nonceB64"].as_str().unwrap());
        assert_eq!(STANDARD_B64.encode(rpk), c["hostChallengeMessage"]["relayEphemeralPublicKeyB64"].as_str().unwrap());

        // host side: open with host sk + relay ephemeral pk
        let host_box = SalsaBox::new(&PublicKey::from(rpk), &SecretKey::from(hsk));
        let mut obuf = ct[16..].to_vec();
        host_box.decrypt_in_place_detached(GenericArray::from_slice(&nonce), b"", &mut obuf, GenericArray::from_slice(&ct[..16])).unwrap();
        assert_eq!(obuf, pt);
        // wrong key fails
        let bad = SalsaBox::new(&PublicKey::from(rpk), &SecretKey::from([7u8; 32]));
        let mut b2 = ct[16..].to_vec();
        assert!(bad.decrypt_in_place_detached(GenericArray::from_slice(&nonce), b"", &mut b2, GenericArray::from_slice(&ct[..16])).is_err());

        // HMAC proof
        let mut mi = b"orca-relay-host-proof/v1\0ack\0".to_vec();
        mi.extend_from_slice(&t);
        assert_eq!(hex::encode(&mi), c["macInputHex"].as_str().unwrap());
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&secret).unwrap();
        m.update(&mi);
        let proof = m.finalize().into_bytes();
        assert_eq!(hex::encode(proof), c["proofHex"].as_str().unwrap());
        assert_eq!(STANDARD_B64.encode(proof), c["proofB64"].as_str().unwrap());
    }
}

const STANDARD_B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

#[test]
fn upstream_crosscheck() {
    let v = load("upstream-crosscheck.json");
    let f = &v["upstreamFixture"];
    let t = transcript(&f["hello"], &f["ready"]);
    assert_eq!(hex::encode(&t), f["transcriptHex"].as_str().unwrap());
    let th: [u8; 32] = Sha256::digest(&t).into();
    assert_eq!(hex::encode(th), f["transcriptHashHex"].as_str().unwrap());
    // injected shared secret is used directly as IKM
    let s = schedule(&h(&f["sharedSecretHex"]), &b64_canon(f["hello"]["clientNonceB64"].as_str().unwrap()),
        &b64_canon(f["ready"]["desktopNonceB64"].as_str().unwrap()), &th);
    assert_eq!(hex::encode(s.m2d), f["mobileToDesktopKeyHex"].as_str().unwrap());
    assert_eq!(hex::encode(s.d2m), f["desktopToMobileKeyHex"].as_str().unwrap());
    assert_eq!(hex::encode(s.sid), f["sessionIdHex"].as_str().unwrap());

    let u = &v["upstreamFramingTest"];
    let (_, _, _, frame) = seal(&arr32(&h(&u["keyHex"])), &arr32(&h(&u["sessionIdHex"])), 0, 0, 0, u["payload"].as_str().unwrap().as_bytes());
    assert_eq!(hex::encode(frame), u["frameHex"].as_str().unwrap());
}
