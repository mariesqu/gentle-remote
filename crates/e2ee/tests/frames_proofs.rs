//! Sealed frames, device proofs and the relay host proof against the golden vectors
//! generated from pinned Orca 8e2fc87, plus the rejection paths the vectors do not cover.
use crypto_secretbox::{AeadInPlace, KeyInit, XSalsa20Poly1305};
use gentle_remote_e2ee::{
    Clock, Direction, Error, Kind, Opener, Purpose, RelayChallenge, RelayHostContext, Sealer,
    SharedKey, StaticHostKey, Transport, Zeroizing, answer_relay_host_challenge, host_channel,
    respond, sign_device_proof, verify_device_proof,
};
use serde_json::Value;

/// Keys, array lengths and per-element keys each vector file must have; checked on load so a
/// changed fixture fails with a message naming the file and the key, not an anonymous unwrap.
type Shape = (
    &'static [&'static str],
    &'static [(&'static str, usize, &'static [&'static str])],
);

fn shape(name: &str) -> Shape {
    const FR: &[&str] = &[
        "direction",
        "counter",
        "payloadKind",
        "payloadHex",
        "frameHex",
    ];
    const RJ: &[&str] = &[
        "name",
        "direction",
        "expectedCounter",
        "payloadKind",
        "frameHex",
    ];
    match name {
        "e2ee-v2-direct.json" | "e2ee-v2-relay.json" => (
            &[
                "inputs.hostSecretKeyHex",
                "inputs.desktopNonceHex",
                "inputs.relayHostId",
                "messages.helloJson",
            ],
            &[("frames", 6, FR), ("rejections", 7, RJ)],
        ),
        "device-proofs.json" => (
            &[
                "inputs.deviceSeedHex",
                "inputs.devicePublicKeyHex",
                "inputs.transcriptHashHex",
            ],
            &[("proofs", 4, &["signatureHex"])],
        ),
        "relay-host-proof.json" => (
            &[],
            &[(
                "cases",
                2,
                &[
                    "inputs",
                    "transcriptHex",
                    "proofHex",
                    "challengeBox.ciphertextHex",
                ],
            )],
        ),
        "upstream-crosscheck.json" => (
            &[
                "upstreamFramingTest.keyHex",
                "upstreamFramingTest.sessionIdHex",
                "upstreamFramingTest.frameHex",
                "upstreamFramingTest.payload",
            ],
            &[],
        ),
        other => panic!("no expected shape registered for fixture {other}"),
    }
}

fn at<'a>(v: &'a Value, file: &str, path: &str) -> &'a Value {
    path.split('.').fold(v, |c, k| {
        c.get(k)
            .unwrap_or_else(|| panic!("{file}: missing key `{path}` (no `{k}`)"))
    })
}

fn vector(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("{name}: cannot read {p}: {e}"));
    let v: Value =
        serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{name}: not valid JSON: {e}"));
    let (keys, arrays) = shape(name);
    for k in keys {
        at(&v, name, k);
    }
    for (path, len, elem) in arrays {
        let arr = at(&v, name, path)
            .as_array()
            .unwrap_or_else(|| panic!("{name}: `{path}` is not an array"));
        assert_eq!(arr.len(), *len, "{name}: `{path}` length");
        for e in arr {
            for k in *elem {
                at(e, name, k);
            }
        }
    }
    if name.starts_with("e2ee-v2-") {
        for k in [
            "sessionIdHex",
            "mobileToDesktopKeyHex",
            "desktopToMobileKeyHex",
        ] {
            at(&v, name, &format!("keySchedule.{k}"));
        }
    }
    v
}
fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn h<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().unwrap()
}
fn dir(v: &Value) -> Direction {
    match v.as_str() {
        Some("mobile-to-desktop") => Direction::MobileToDesktop,
        Some("desktop-to-mobile") => Direction::DesktopToMobile,
        other => panic!("fixture: unknown direction {other:?}"),
    }
}
fn kind(v: &Value) -> Kind {
    match v.as_str() {
        Some("text") => Kind::Text,
        Some("binary") => Kind::Binary,
        other => panic!("fixture: unknown payload kind {other:?}"),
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

#[test]
fn authentication_accepts_only_the_auth_proof_for_this_transcript() {
    use gentle_remote_e2ee::authenticate_device;

    let v = vector("device-proofs.json");
    let public = h(&v["inputs"]["devicePublicKeyHex"]);
    let session_a = h(&v["inputs"]["transcriptHashHex"]);
    let auth_proof = h(&v["proofs"][0]["signatureHex"]);
    let redeem_proof = h(&v["proofs"][1]["signatureHex"]);
    let mut session_b = session_a;
    session_b[0] ^= 1;
    assert_eq!(
        authenticate_device(&session_a, &public, &auth_proof)
            .unwrap()
            .as_bytes(),
        &public
    );
    assert_eq!(
        authenticate_device(&session_b, &public, &auth_proof),
        Err(Error::BadDeviceProof)
    );
    assert_eq!(
        authenticate_device(&session_a, &public, &redeem_proof),
        Err(Error::BadDeviceProof)
    );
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
fn host_fields(i: &Value, issued: u64, expires: u64) -> Vec<(&'static str, Vec<u8>)> {
    let s = |k: &str| i[k].as_str().unwrap().as_bytes().to_vec();
    let prev = i["previousGeneration"]
        .as_u64()
        .map_or(vec![], |p| p.to_be_bytes().to_vec());
    vec![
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
    ]
}

fn encode(fields: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut t = vec![];
    for (k, v) in fields {
        field(&mut t, k, v);
    }
    t
}

fn host_transcript(i: &Value, issued: u64, expires: u64) -> Vec<u8> {
    encode(&host_fields(i, issued, expires))
}

const DOMAIN: &[u8] = b"orca-relay-host-challenge/v1\0";

fn envelope(domain: &[u8], len: u32, transcript: &[u8], secret: &[u8], tail: &[u8]) -> Vec<u8> {
    [domain, &len.to_be_bytes(), transcript, secret, tail].concat()
}

/// Seals (transcript, secret) to the host the way the relay does: nacl.box, mac first.
fn seal_challenge(i: &Value, transcript: &[u8], expires_at: u64) -> RelayChallenge {
    let secret = hx(&i["challengeSecretHex"]);
    let len = transcript.len() as u32;
    seal_plaintext(
        i,
        envelope(DOMAIN, len, transcript, &secret, &[]),
        expires_at,
    )
}

/// Seals an arbitrary (possibly malformed) plaintext the way the relay would.
fn seal_plaintext(i: &Value, mut pt: Vec<u8>, expires_at: u64) -> RelayChallenge {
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

const CASE_FILE: &str = "relay-host-proof.json";

#[test]
fn every_transcript_field_and_the_issued_after_expiry_case_are_enforced() {
    let cases = vector(CASE_FILE);
    let i = &cases["cases"][0]["inputs"];
    let (issued, expires) = (
        i["issuedAt"].as_u64().unwrap(),
        i["expiresAt"].as_u64().unwrap(),
    );
    let host = host_of(i);
    let ask = |f: &[(&str, Vec<u8>)]| {
        let ch = seal_challenge(i, &encode(f), expires);
        answer_relay_host_challenge(&host, &ch, &ctx(i), &FixedClock(issued))
    };
    let base = host_fields(i, issued, expires);
    assert_eq!(base.len(), 16);
    assert!(ask(&base).is_ok());
    for idx in 0..base.len() {
        let mut f = base.clone();
        let name = f[idx].0;
        let v = &mut f[idx].1;
        // issuedAt needs a value that is wrong in a way the window alone would not catch.
        let want = match name {
            "issuedAt" => {
                *v = (expires + 1).to_be_bytes().to_vec();
                "issuedAt"
            }
            _ => {
                match v.last_mut() {
                    Some(b) => *b ^= 1,
                    None => v.push(1),
                }
                if name == "expiresAt" {
                    "expiry-consistent"
                } else {
                    name
                }
            }
        };
        assert_eq!(ask(&f), Err(Error::ChallengeInvalid(want)), "{name}");
    }
}

#[test]
fn malformed_envelopes_are_rejected() {
    let cases = vector(CASE_FILE);
    let i = &cases["cases"][0]["inputs"];
    let (issued, expires) = (
        i["issuedAt"].as_u64().unwrap(),
        i["expiresAt"].as_u64().unwrap(),
    );
    let host = host_of(i);
    let t = host_transcript(i, issued, expires);
    let (n, secret) = (t.len() as u32, hx(&i["challengeSecretHex"]));
    let ask = |pt: Vec<u8>| {
        let ch = seal_plaintext(i, pt, expires);
        answer_relay_host_challenge(&host, &ch, &ctx(i), &FixedClock(issued))
    };
    assert!(ask(envelope(DOMAIN, n, &t, &secret, &[])).is_ok());
    let envelope_err = Err(Error::ChallengeInvalid("envelope"));
    let bad = [
        (
            "wrong domain",
            envelope(b"orca-relay-host-challenge/v2\0", n, &t, &secret, &[]),
        ),
        (
            "length short by one",
            envelope(DOMAIN, n - 1, &t, &secret, &[]),
        ),
        (
            "length long by one",
            envelope(DOMAIN, n + 1, &t, &secret, &[]),
        ),
        (
            "length beyond the plaintext",
            envelope(DOMAIN, u32::MAX, &t, &secret, &[]),
        ),
        ("short secret", envelope(DOMAIN, n, &t, &secret[..31], &[])),
        ("trailing byte", envelope(DOMAIN, n, &t, &secret, &[0])),
        ("empty", vec![]),
    ];
    for (what, pt) in bad {
        assert_eq!(ask(pt), envelope_err, "{what}");
    }
}

/// Field order is fixed by the vectors (spike 3 README) and enforced: names must be exactly
/// the sixteen, in order, with no duplicates, nothing missing and nothing extra.
#[test]
fn transcript_structure_is_exact_and_ordered() {
    let cases = vector(CASE_FILE);
    let i = &cases["cases"][0]["inputs"];
    let (issued, expires) = (
        i["issuedAt"].as_u64().unwrap(),
        i["expiresAt"].as_u64().unwrap(),
    );
    let host = host_of(i);
    let ask = |f: &[(&str, Vec<u8>)]| {
        let ch = seal_challenge(i, &encode(f), expires);
        answer_relay_host_challenge(&host, &ch, &ctx(i), &FixedClock(issued))
    };
    let base = host_fields(i, issued, expires);
    let structure = Err(Error::ChallengeInvalid("structure"));
    let mut fifteen = base.clone();
    fifteen.pop();
    assert_eq!(ask(&fifteen), structure, "15 fields");
    let mut seventeen = base.clone();
    seventeen.push(("extra", vec![]));
    assert_eq!(ask(&seventeen), structure, "17 fields");
    let mut many = base.clone();
    many.extend((0..10_000).map(|_| ("extra", vec![])));
    assert_eq!(ask(&many), structure, "many fields");
    let mut dup = base.clone();
    dup[15].0 = "protocol";
    assert_eq!(ask(&dup), structure, "duplicate name");
    let mut reordered = base.clone();
    reordered.swap(0, 1);
    assert_eq!(ask(&reordered), structure, "reordered");
}

#[test]
fn device_proofs_are_verified_strictly() {
    let v = vector("device-proofs.json");
    let public: [u8; 32] = h(&v["inputs"]["devicePublicKeyHex"]);
    let hash: [u8; 32] = h(&v["inputs"]["transcriptHashHex"]);
    let sig: [u8; 64] = h(&v["proofs"][0]["signatureHex"]);
    assert_eq!(
        verify_device_proof(&public, Purpose::Auth, &hash, &sig),
        Ok(())
    );
    // Small-order key (the identity point) with the signature a non-strict verifier accepts
    // for any message: R = identity, S = 0.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut forged = [0u8; 64];
    forged[0] = 1;
    assert_eq!(
        verify_device_proof(&identity, Purpose::Auth, &hash, &forged),
        Err(Error::BadDeviceProof)
    );
    // Non-canonical S: the genuine signature with S replaced by S + L (same value mod L).
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut malleated = sig;
    let mut carry = 0u16;
    for (b, l) in malleated[32..].iter_mut().zip(L) {
        let s = u16::from(*b) + u16::from(l) + carry;
        (*b, carry) = (s as u8, s >> 8);
    }
    assert_eq!(carry, 0);
    assert_ne!(malleated, sig);
    assert_eq!(
        verify_device_proof(&public, Purpose::Auth, &hash, &malleated),
        Err(Error::BadDeviceProof)
    );
}

/// Seals `header || payload` under the real key and the real nonce for (sid, mobile-to-desktop,
/// text, counter 0) but lets the caller choose the inner header, so only the decrypted-header
/// check can reject it.
fn seal_with_inner_header(
    key: &[u8; 32],
    sid: &[u8; 32],
    inner: &[u8; 42],
    payload: &[u8],
) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(&sid[..12]);
    nonce[12..16].copy_from_slice(&[2, 0, 0, 0]);
    let mut buf = [inner.as_slice(), payload].concat();
    let tag = XSalsa20Poly1305::new(key.into())
        .encrypt_in_place_detached((&nonce).into(), b"", &mut buf)
        .unwrap();
    [&nonce[..], tag.as_slice(), &buf].concat()
}

#[test]
fn a_frame_whose_decrypted_header_differs_is_rejected_even_with_the_right_key_and_nonce() {
    let (key, sid) = ([5u8; 32], [6u8; 32]);
    let mut good = [0u8; 42];
    good[..32].copy_from_slice(&sid);
    // good[32] = direction 0, good[33] = kind 0, good[34..] = counter 0 (all zero already).
    // Control: the untampered header opens, so the failures below come from the header alone.
    let mut rx = Opener::new(&key, &sid, Direction::MobileToDesktop);
    let frame = seal_with_inner_header(&key, &sid, &good, b"hi");
    assert_eq!(rx.open(Kind::Text, &frame).unwrap(), b"hi");
    for (name, at) in [
        ("session id", 0),
        ("direction", 32),
        ("kind", 33),
        ("counter", 41),
    ] {
        let mut bad = good;
        bad[at] ^= 1;
        let frame = seal_with_inner_header(&key, &sid, &bad, b"hi");
        let mut rx = Opener::new(&key, &sid, Direction::MobileToDesktop);
        assert_eq!(
            rx.open(Kind::Text, &frame),
            Err(Error::FrameRejected),
            "{name}"
        );
        // The rejection did not advance the counter: the genuine frame 0 still opens.
        let ok = seal_with_inner_header(&key, &sid, &good, b"ok");
        assert_eq!(rx.open(Kind::Text, &ok).unwrap(), b"ok", "{name}");
    }
}
