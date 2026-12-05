//! Sealed frames, device proofs and the relay host proof against the golden vectors
//! generated from pinned Orca 8e2fc87, plus the rejection paths the vectors do not cover.
use crypto_secretbox::{AeadInPlace, KeyInit, XSalsa20Poly1305};
use gentle_remote_e2ee::{
    Clock, Direction, Error, Kind, Opener, Purpose, RelayChallenge, RelayHostContext, Sealer,
    SharedKey, StaticHostKey, Transport, Zeroizing, answer_relay_host_challenge, host_channel,
    respond, sign_device_proof, verify_device_proof,
};
use serde_json::Value;

fn vector(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}
fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn h<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().unwrap()
}
fn dir(v: &Value) -> Direction {
    match v.as_str().unwrap() {
        "mobile-to-desktop" => Direction::MobileToDesktop,
        _ => Direction::DesktopToMobile,
    }
}
fn kind(v: &Value) -> Kind {
    if v.as_str() == Some("text") {
        Kind::Text
    } else {
        Kind::Binary
    }
}
const FILES: [&str; 2] = ["e2ee-v2-direct.json", "e2ee-v2-relay.json"];

fn key_for(v: &Value, d: &Value) -> [u8; 32] {
    let ks = &v["keySchedule"];
    h(&ks[if dir(d) == Direction::MobileToDesktop {
        "mobileToDesktopKeyHex"
    } else {
        "desktopToMobileKeyHex"
    }])
}

#[test]
fn frames_reproduce_the_vectors_through_the_host_channel() {
    for f in FILES {
        let v = vector(f);
        let (i, m) = (&v["inputs"], &v["messages"]);
        let host = StaticHostKey::from_secret(Zeroizing::new(h(&i["hostSecretKeyHex"])));
        let transport = i["relayHostId"]
            .as_str()
            .map_or(Transport::Direct, |s| Transport::Relay(s.to_owned()));
        let est = respond(
            &host,
            m["helloJson"].as_str().unwrap().as_bytes(),
            h(&i["desktopNonceHex"]),
            &transport,
        )
        .unwrap();
        let (mut tx, mut rx) = host_channel(&est.keys);
        let sid: [u8; 32] = h(&v["keySchedule"]["sessionIdHex"]);
        let mut mobile_tx = Sealer::new(
            &key_for(&v, &"mobile-to-desktop".into()),
            &sid,
            Direction::MobileToDesktop,
        );
        let mut mobile_rx = Opener::new(
            &key_for(&v, &"desktop-to-mobile".into()),
            &sid,
            Direction::DesktopToMobile,
        );
        for fr in v["frames"].as_array().unwrap() {
            let (k, payload, want) = (
                kind(&fr["payloadKind"]),
                hx(&fr["payloadHex"]),
                hx(&fr["frameHex"]),
            );
            if dir(&fr["direction"]) == Direction::MobileToDesktop {
                assert_eq!(mobile_tx.seal(k, &payload).unwrap(), want, "{f}");
                assert_eq!(rx.open(k, &want).unwrap(), payload, "{f}");
            } else {
                assert_eq!(tx.seal(k, &payload).unwrap(), want, "{f}");
                assert_eq!(mobile_rx.open(k, &want).unwrap(), payload, "{f}");
            }
        }
    }
}

#[test]
fn upstream_framing_fixture_opens() {
    let u = &vector("upstream-crosscheck.json")["upstreamFramingTest"];
    let mut rx = Opener::new(
        &h(&u["keyHex"]),
        &h(&u["sessionIdHex"]),
        Direction::MobileToDesktop,
    );
    let got = rx.open(Kind::Text, &hx(&u["frameHex"])).unwrap();
    assert_eq!(got, u["payload"].as_str().unwrap().as_bytes());
}

#[test]
fn gap_replay_reflection_kind_tamper_and_truncation_are_rejected_without_advancing() {
    for f in FILES {
        let v = vector(f);
        let sid: [u8; 32] = h(&v["keySchedule"]["sessionIdHex"]);
        let frames = v["frames"].as_array().unwrap();
        assert_eq!(v["rejections"].as_array().unwrap().len(), 7);
        for r in v["rejections"].as_array().unwrap() {
            let (d, want_ctr) = (dir(&r["direction"]), r["expectedCounter"].as_u64().unwrap());
            let mut rx = Opener::new(&key_for(&v, &r["direction"]), &sid, d);
            let mine = |c: u64| {
                frames
                    .iter()
                    .find(|x| dir(&x["direction"]) == d && x["counter"] == c)
                    .unwrap()
            };
            for c in 0..want_ctr {
                let g = mine(c);
                rx.open(kind(&g["payloadKind"]), &hx(&g["frameHex"]))
                    .unwrap();
            }
            let name = r["name"].as_str().unwrap();
            let expect = if name.contains("truncated") {
                Error::FrameTruncated
            } else {
                Error::FrameRejected
            };
            let bad = hx(&r["frameHex"]);
            assert_eq!(
                rx.open(kind(&r["payloadKind"]), &bad),
                Err(expect),
                "{f}: {name}"
            );
            // The rejection left the counter alone: the genuine next frame still opens.
            let g = mine(want_ctr);
            assert!(
                rx.open(kind(&g["payloadKind"]), &hx(&g["frameHex"]))
                    .is_ok(),
                "{f}: {name}"
            );
        }
    }
}

#[test]
fn a_dropped_frame_is_a_gap_and_the_stream_cannot_resume() {
    let (key, sid) = ([7u8; 32], [8u8; 32]);
    let mut tx = Sealer::new(&key, &sid, Direction::MobileToDesktop);
    let mut rx = Opener::new(&key, &sid, Direction::MobileToDesktop);
    let frames: Vec<_> = (0..3).map(|n| tx.seal(Kind::Text, &[n]).unwrap()).collect();
    assert_eq!(rx.open(Kind::Text, &frames[0]).unwrap(), [0]);
    assert_eq!(rx.open(Kind::Text, &frames[2]), Err(Error::FrameRejected));
    assert_eq!(rx.open(Kind::Text, &frames[1]).unwrap(), [1]);
    assert_eq!(rx.open(Kind::Text, &frames[1]), Err(Error::FrameRejected));
}

#[test]
fn downgrade_to_legacy_is_rejected_at_the_handshake_and_in_the_frame_layer() {
    let v = vector(FILES[0]);
    let host = StaticHostKey::from_secret(Zeroizing::new(h(&v["inputs"]["hostSecretKeyHex"])));
    let mut hello: Value =
        serde_json::from_str(v["messages"]["helloJson"].as_str().unwrap()).unwrap();
    for legacy in [Some(Value::from(1)), None, Some(Value::from(3))] {
        match &legacy {
            Some(x) => hello["v"] = x.clone(),
            None => {
                hello.as_object_mut().unwrap().remove("v");
            }
        }
        let got = respond(
            &host,
            hello.to_string().as_bytes(),
            [9; 32],
            &Transport::Direct,
        );
        assert!(matches!(got, Err(Error::Legacy)), "{legacy:?}");
    }
    // A legacy (random-nonce NaCl box) frame is not a v2 frame, whatever its length.
    let mut rx = Opener::new(&[1; 32], &[2; 32], Direction::MobileToDesktop);
    assert_eq!(rx.open(Kind::Text, &[0x55; 120]), Err(Error::FrameRejected));
}

#[test]
fn device_proofs_reproduce_the_vectors_and_bind_purpose_hash_and_signature() {
    let v = vector("device-proofs.json");
    let (seed, public) = (
        Zeroizing::new(h::<32>(&v["inputs"]["deviceSeedHex"])),
        h::<32>(&v["inputs"]["devicePublicKeyHex"]),
    );
    let hash: [u8; 32] = h(&v["inputs"]["transcriptHashHex"]);
    let purposes = [
        Purpose::Auth,
        Purpose::Redeem,
        Purpose::Register,
        Purpose::ShareSend,
    ];
    for (p, e) in purposes.into_iter().zip(v["proofs"].as_array().unwrap()) {
        let sig: [u8; 64] = h(&e["signatureHex"]);
        assert_eq!(sign_device_proof(&seed, p, &hash), sig);
        assert_eq!(verify_device_proof(&public, p, &hash, &sig), Ok(()));
        let other = purposes[(purposes.iter().position(|x| *x == p).unwrap() + 1) % 4];
        assert_eq!(
            verify_device_proof(&public, other, &hash, &sig),
            Err(Error::BadDeviceProof)
        );
        assert_eq!(
            verify_device_proof(&public, p, &[0; 32], &sig),
            Err(Error::BadDeviceProof)
        );
        let mut bad = sig;
        bad[63] ^= 1;
        assert_eq!(
            verify_device_proof(&public, p, &hash, &bad),
            Err(Error::BadDeviceProof)
        );
    }
}

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    for p in [name.as_bytes(), value] {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
}

/// Rebuilds the 16-field transcript (README of spike 3) so windows and times can be varied.
fn host_transcript(i: &Value, issued: u64, expires: u64) -> Vec<u8> {
    let s = |k: &str| i[k].as_str().unwrap().as_bytes().to_vec();
    let prev = i["previousGeneration"]
        .as_u64()
        .map_or(vec![], |p| p.to_be_bytes().to_vec());
    let mut t = vec![];
    for (k, v) in [
        ("protocol", b"orca-relay-host-proof/v1".to_vec()),
        ("version", vec![1]),
        ("relayOrigin", s("relayOrigin")),
        (
            "relayEphemeralPublicKey",
            hx(&i["relayEphemeralPublicKeyHex"]),
        ),
        ("challengeNonce", hx(&i["challengeNonceHex"])),
        ("challengeId", s("challengeId")),
        ("issuedAt", issued.to_be_bytes().to_vec()),
        ("expiresAt", expires.to_be_bytes().to_vec()),
        ("userId", s("userId")),
        ("profileId", s("profileId")),
        ("organizationId", s("organizationId")),
        ("relayHostId", s("relayHostId")),
        ("hostPublicKey", hx(&i["hostPublicKeyHex"])),
        (
            "assignmentEpoch",
            i["assignmentEpoch"]
                .as_u64()
                .unwrap()
                .to_be_bytes()
                .to_vec(),
        ),
        ("previousGeneration", prev),
        (
            "resumeRequested",
            vec![u8::from(i["resumeRequested"].as_bool().unwrap())],
        ),
    ] {
        field(&mut t, k, &v);
    }
    t
}

/// Seals (transcript, secret) to the host the way the relay does: nacl.box, mac first.
fn seal_challenge(i: &Value, transcript: &[u8], expires_at: u64) -> RelayChallenge {
    let mut pt = b"orca-relay-host-challenge/v1\0".to_vec();
    pt.extend_from_slice(&(transcript.len() as u32).to_be_bytes());
    pt.extend_from_slice(transcript);
    pt.extend_from_slice(&hx(&i["challengeSecretHex"]));
    let shared = SharedKey::box_before(
        &h(&i["relayEphemeralSecretKeyHex"]),
        &h(&i["hostPublicKeyHex"]),
    )
    .unwrap();
    let nonce: [u8; 24] = h(&i["challengeNonceHex"]);
    let tag = XSalsa20Poly1305::new(shared.as_bytes().into())
        .encrypt_in_place_detached((&nonce).into(), b"", &mut pt)
        .unwrap();
    RelayChallenge {
        challenge_id: i["challengeId"].as_str().unwrap().to_owned(),
        relay_ephemeral_public_key: h(&i["relayEphemeralPublicKeyHex"]),
        nonce,
        ciphertext: [tag.as_slice(), &pt].concat(),
        expires_at,
    }
}

fn ctx(i: &Value) -> RelayHostContext<'_> {
    let s = |k: &str| i[k].as_str().unwrap();
    RelayHostContext {
        relay_origin: s("relayOrigin"),
        user_id: s("userId"),
        profile_id: s("profileId"),
        organization_id: s("organizationId"),
        relay_host_id: s("relayHostId"),
        assignment_epoch: i["assignmentEpoch"].as_u64().unwrap(),
        previous_generation: i["previousGeneration"].as_u64(),
        resume_requested: i["resumeRequested"].as_bool().unwrap(),
    }
}

fn host_of(i: &Value) -> StaticHostKey {
    StaticHostKey::from_secret(Zeroizing::new(h(&i["hostSecretKeyHex"])))
}

#[test]
fn relay_host_proof_reproduces_the_vectors() {
    for case in vector("relay-host-proof.json")["cases"].as_array().unwrap() {
        let i = &case["inputs"];
        let (issued, expires) = (
            i["issuedAt"].as_u64().unwrap(),
            i["expiresAt"].as_u64().unwrap(),
        );
        let t = host_transcript(i, issued, expires);
        assert_eq!(t, hx(&case["transcriptHex"]));
        let rebuilt = seal_challenge(i, &t, expires);
        assert_eq!(
            rebuilt.ciphertext,
            hx(&case["challengeBox"]["ciphertextHex"])
        );
        let clock = FixedClock(i["hostNowForSkewCheck"].as_u64().unwrap());
        let proof = answer_relay_host_challenge(&host_of(i), &rebuilt, &ctx(i), &clock).unwrap();
        assert_eq!(proof.to_vec(), hx(&case["proofHex"]));
    }
}

#[test]
fn relay_host_proof_enforces_the_skew_the_window_and_every_context_field() {
    let cases = vector("relay-host-proof.json");
    let i = &cases["cases"][0]["inputs"];
    let (issued, expires) = (
        i["issuedAt"].as_u64().unwrap(),
        i["expiresAt"].as_u64().unwrap(),
    );
    let host = host_of(i);
    let t = host_transcript(i, issued, expires);
    let ch = seal_challenge(i, &t, expires);
    let ask = |c: &RelayChallenge, x: &RelayHostContext<'_>, now: u64| {
        answer_relay_host_challenge(&host, c, x, &FixedClock(now))
    };
    // 30 s skew, both ends inclusive.
    assert!(ask(&ch, &ctx(i), issued - 30_000).is_ok());
    assert_eq!(ask(&ch, &ctx(i), issued - 30_001), Err(Error::ClockSkew));
    assert!(ask(&ch, &ctx(i), expires + 30_000).is_ok());
    assert_eq!(ask(&ch, &ctx(i), expires + 30_001), Err(Error::ClockSkew));
    // 10 s window: exactly 10 s passes (the vector), one millisecond more does not.
    let wide = seal_challenge(i, &host_transcript(i, issued, expires + 1), expires + 1);
    assert_eq!(
        ask(&wide, &ctx(i), issued),
        Err(Error::ChallengeInvalid("window"))
    );
    // The signed expiry must match the one the relay announced.
    let lied = RelayChallenge {
        expires_at: expires - 1,
        ..seal_challenge(i, &t, expires)
    };
    assert_eq!(
        ask(&lied, &ctx(i), issued),
        Err(Error::ChallengeInvalid("expiry-consistent"))
    );
    // Every other transcript field is compared against the host's own context.
    let mut c = ctx(i);
    c.relay_host_id = "AAAAAAAAAAAAAAAA";
    assert_eq!(
        ask(&ch, &c, issued),
        Err(Error::ChallengeInvalid("relayHostId"))
    );
    let mut c = ctx(i);
    c.previous_generation = None;
    assert_eq!(
        ask(&ch, &c, issued),
        Err(Error::ChallengeInvalid("previousGeneration"))
    );
    let mut c = ctx(i);
    c.resume_requested = false;
    assert_eq!(
        ask(&ch, &c, issued),
        Err(Error::ChallengeInvalid("resumeRequested"))
    );
    let mut c = ctx(i);
    c.assignment_epoch += 1;
    assert_eq!(
        ask(&ch, &c, issued),
        Err(Error::ChallengeInvalid("assignmentEpoch"))
    );
    // A challenge not sealed to this host, or tampered with, never opens.
    let other = StaticHostKey::from_secret(Zeroizing::new([5; 32]));
    assert!(answer_relay_host_challenge(&other, &ch, &ctx(i), &FixedClock(issued)).is_err());
    let mut tampered = seal_challenge(i, &t, expires);
    *tampered.ciphertext.last_mut().unwrap() ^= 1;
    assert_eq!(
        ask(&tampered, &ctx(i), issued),
        Err(Error::ChallengeInvalid("open"))
    );
}
