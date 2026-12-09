//! The pure mint-request verifier: headers, canonical message, signature, skew, nonces, limits.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_issuer::{
    EnrolStatus, Enrolment,
    mint_auth::{
        GLOBAL_BURST, HOST_BURST, HOST_REFILL_SECS, MintError, MintGate, MonoClock,
        NONCE_PER_KEY_CAP, NONCE_TTL_SECS, NonceCache, RateLimiter, SKEW_SECS, SignedHeaders,
        authenticate, canonical_message, keyid_of,
    },
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::Value;

const NOW: u64 = 1_700_000_000;
const NONCE: [u8; 16] = [7; 16];
const UNAUTH: Result<String, MintError> = Err(MintError::Unauthorized);

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn sec1(k: &SigningKey) -> Vec<u8> {
    k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

fn enrolment(seed: u8, status: EnrolStatus) -> Enrolment {
    let pk = sec1(&key(seed));
    Enrolment {
        keyid: keyid_of(&pk),
        pubkey: URL_SAFE_NO_PAD.encode(&pk),
        sub: "alice".into(),
        prof: "p1".into(),
        org: None,
        relay_host_id: format!("host-{seed}"),
        status,
        revoked_at: None,
        created: 1,
    }
}

fn sign(k: &SigningKey, keyid: &str, ts: u64, nonce: &[u8], body: &[u8]) -> Signature {
    let sig: Signature = k.sign(&canonical_message(keyid, ts, nonce, body));
    sig.normalize_s()
}

struct Req {
    keyid: String,
    ts: u64,
    nonce: Vec<u8>,
    sig: Signature,
    body: Vec<u8>,
}

fn req(seed: u8, ts: u64, nonce: &[u8], body: &[u8]) -> Req {
    let keyid = keyid_of(&sec1(&key(seed)));
    let sig = sign(&key(seed), &keyid, ts, nonce, body);
    Req {
        keyid,
        ts,
        nonce: nonce.to_vec(),
        sig,
        body: body.to_vec(),
    }
}

impl Req {
    fn headers(&self) -> Result<SignedHeaders, MintError> {
        SignedHeaders::parse(
            &self.keyid,
            &self.ts.to_string(),
            &URL_SAFE_NO_PAD.encode(&self.nonce),
            &URL_SAFE_NO_PAD.encode(self.sig.to_bytes()),
        )
    }
}

fn check(r: &Req, store: &[Enrolment], now: u64) -> Result<String, MintError> {
    authenticate(&r.headers()?, &r.body, store, now).map(|e| e.keyid.clone())
}

fn active() -> Vec<Enrolment> {
    vec![enrolment(1, EnrolStatus::Active)]
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn shared_vector_pins_the_canonical_message_and_the_signature() {
    let v: Value = serde_json::from_str(include_str!("vectors/mint-request.json")).unwrap();
    let k = SigningKey::from_slice(&hex(v["secret_hex"].as_str().unwrap())).unwrap();
    let pk = sec1(&k);
    assert_eq!(URL_SAFE_NO_PAD.encode(&pk), v["pubkey"]);
    let keyid = keyid_of(&pk);
    assert_eq!(keyid, v["keyid"]);
    let ts = v["timestamp"].as_u64().unwrap();
    let nonce = hex(v["nonce_hex"].as_str().unwrap());
    assert_eq!(URL_SAFE_NO_PAD.encode(&nonce), v["nonce"]);
    let body = hex(v["body_hex"].as_str().unwrap());
    let msg = canonical_message(&keyid, ts, &nonce, &body);
    assert_eq!(hex_of(&msg), v["canonical_hex"].as_str().unwrap());
    let sig = sign(&k, &keyid, ts, &nonce, &body);
    assert_eq!(URL_SAFE_NO_PAD.encode(sig.to_bytes()), v["signature"]);
    let store = vec![Enrolment {
        keyid: keyid.clone(),
        pubkey: v["pubkey"].as_str().unwrap().into(),
        ..enrolment(1, EnrolStatus::Active)
    }];
    let h = SignedHeaders::parse(
        &keyid,
        &ts.to_string(),
        v["nonce"].as_str().unwrap(),
        v["signature"].as_str().unwrap(),
    )
    .unwrap();
    assert!(authenticate(&h, &body, &store, ts).is_ok());
}

#[test]
fn canonical_message_is_length_prefixed_so_fields_cannot_shift() {
    let a = canonical_message("ab", 1, &NONCE, b"");
    assert_eq!(a[..4], 21u32.to_be_bytes());
    assert_eq!(&a[4..25], b"gentle-remote/v1/mint");
    assert_ne!(a, canonical_message("a", 1, &NONCE, b""));
    assert_ne!(
        canonical_message("a", 1, &NONCE, b"x"),
        canonical_message("a", 1, &NONCE, b"y")
    );
}

#[test]
fn malformed_headers_are_all_unauthorized() {
    let ok = req(1, NOW, &NONCE, b"");
    let n = URL_SAFE_NO_PAD.encode(NONCE);
    let s = URL_SAFE_NO_PAD.encode(ok.sig.to_bytes());
    let ts = NOW.to_string();
    let parse = SignedHeaders::parse;
    assert!(parse(&ok.keyid, &ts, &n, &s).is_ok());
    assert!(parse(&ok.keyid, &ts, &URL_SAFE_NO_PAD.encode([1u8; 32]), &s).is_ok());
    let b64 = |n: usize| URL_SAFE_NO_PAD.encode(vec![1u8; n]);
    let cases = [
        parse("", &ts, &n, &s),
        parse(&"k".repeat(65), &ts, &n, &s),
        parse(&ok.keyid, "", &n, &s),
        parse(&ok.keyid, "+5", &n, &s),
        parse(&ok.keyid, " 5", &n, &s),
        parse(&ok.keyid, "1e3", &n, &s),
        parse(&ok.keyid, "99999999999999999999999", &n, &s),
        parse(&ok.keyid, &ts, &b64(15), &s),
        parse(&ok.keyid, &ts, &b64(33), &s),
        parse(&ok.keyid, &ts, &format!("{n}=="), &s),
        parse(&ok.keyid, &ts, "!!", &s),
        parse(&ok.keyid, &ts, &n, &b64(63)),
        parse(&ok.keyid, &ts, &n, &b64(65)),
        parse(&ok.keyid, &ts, &n, "!!"),
        parse(&ok.keyid, &ts, &n, &URL_SAFE_NO_PAD.encode([0u8; 64])),
    ];
    for (i, c) in cases.into_iter().enumerate() {
        assert_eq!(c.err(), Some(MintError::Unauthorized), "case {i}");
    }
}

#[test]
fn a_valid_request_authenticates_the_enrolled_record() {
    let r = req(1, NOW, &NONCE, b"{\"sub\":\"evil\"}");
    assert_eq!(check(&r, &active(), NOW).unwrap(), r.keyid);
}

#[test]
fn skew_accepts_sixty_seconds_either_way_and_no_more() {
    let r = req(1, NOW, &NONCE, b"");
    for now in [NOW - SKEW_SECS, NOW, NOW + SKEW_SECS] {
        assert!(check(&r, &active(), now).is_ok(), "{now}");
    }
    for now in [NOW - SKEW_SECS - 1, NOW + SKEW_SECS + 1] {
        assert_eq!(check(&r, &active(), now), UNAUTH);
    }
}

#[test]
fn unknown_revoked_and_wrongly_signed_requests_are_unauthorized() {
    let r = req(1, NOW, &NONCE, b"");
    assert_eq!(check(&r, &[], NOW), UNAUTH);
    assert_eq!(check(&r, &[enrolment(2, EnrolStatus::Active)], NOW), UNAUTH);
    assert_eq!(
        check(&r, &[enrolment(1, EnrolStatus::Revoked)], NOW),
        UNAUTH
    );
    let mut forged = req(1, NOW, &NONCE, b"");
    forged.sig = sign(&key(2), &forged.keyid, NOW, &NONCE, b"");
    assert_eq!(check(&forged, &active(), NOW), UNAUTH);
}

#[test]
fn every_signed_field_is_covered_by_the_signature() {
    assert!(check(&req(1, NOW, &NONCE, b"body"), &active(), NOW).is_ok());
    let mut body = req(1, NOW, &NONCE, b"body");
    body.body = b"other".to_vec();
    let mut ts = req(1, NOW, &NONCE, b"body");
    ts.ts += 1;
    let mut nonce = req(1, NOW, &NONCE, b"body");
    nonce.nonce = vec![8; 16];
    for bad in [body, ts, nonce] {
        assert_eq!(check(&bad, &active(), NOW), UNAUTH);
    }
}

#[test]
fn a_high_s_signature_is_refused_even_though_it_verifies_mathematically() {
    let r = req(1, NOW, &NONCE, b"");
    let (rr, s) = r.sig.split_scalars();
    let high = Signature::from_scalars(rr, -*s).unwrap();
    assert_ne!(high.normalize_s(), high, "test needs a high-S signature");
    let mut bad = req(1, NOW, &NONCE, b"");
    bad.sig = high;
    assert_eq!(bad.headers().err(), Some(MintError::Unauthorized));
}

#[test]
fn nonces_replay_expire_and_saturate_without_evicting_live_ones() {
    let mut c = NonceCache::new(2, 2, NONCE_TTL_SECS);
    assert_eq!(c.insert("k", b"n1", 100), Ok(()));
    assert_eq!(c.insert("k", b"n1", 101), Err(MintError::Unauthorized));
    assert_eq!(c.insert("other", b"n1", 101), Ok(()), "scoped per key");
    assert_eq!(c.insert("k", b"n2", 102), Err(MintError::RateLimited));
    assert_eq!(c.insert("k", b"n1", 102), Err(MintError::Unauthorized));
    assert_eq!(c.insert("k", b"n2", 100 + NONCE_TTL_SECS), Ok(()));
    assert_eq!(c.insert("k", b"n1", 101 + NONCE_TTL_SECS), Ok(()));
}

#[test]
fn host_bucket_bursts_refills_and_never_exceeds_its_burst() {
    let mut l = RateLimiter::new();
    for _ in 0..HOST_BURST {
        assert_eq!(l.check("h", 1000), Ok(()));
    }
    assert_eq!(l.check("h", 1000), Err(MintError::RateLimited));
    let t = 1000 + HOST_REFILL_SECS;
    assert_eq!(l.check("h", t - 1), Err(MintError::RateLimited));
    assert_eq!(l.check("h", t), Ok(()));
    assert_eq!(l.check("h", t), Err(MintError::RateLimited));
    let later = t + 100 * HOST_REFILL_SECS;
    for _ in 0..HOST_BURST {
        assert_eq!(l.check("h", later), Ok(()));
    }
    assert_eq!(l.check("h", later), Err(MintError::RateLimited));
    assert_eq!(l.check("g", later), Ok(()), "hosts are independent");
}

#[test]
fn the_global_cap_limits_all_hosts_and_a_denied_host_does_not_spend_it() {
    let mut l = RateLimiter::new();
    for i in 0..GLOBAL_BURST {
        assert_eq!(l.check(&format!("h{i}"), 5000), Ok(()), "{i}");
    }
    assert_eq!(l.check("fresh", 5000), Err(MintError::RateLimited));
    assert_eq!(l.check("fresh", 5001), Ok(()), "refills one per second");

    let mut l = RateLimiter::new();
    for _ in 0..HOST_BURST {
        l.check("h", 0).unwrap();
    }
    for _ in 0..50 {
        assert_eq!(l.check("h", 0), Err(MintError::RateLimited));
    }
    for i in 0..(GLOBAL_BURST - HOST_BURST) {
        assert_eq!(l.check(&format!("o{i}"), 0), Ok(()), "{i}");
    }
}

/// Admits `r` at wall time `NOW` and monotonic second `mono`.
fn admit(
    gate: &mut MintGate,
    r: &Req,
    store: &[Enrolment],
    mono: u64,
) -> Result<String, MintError> {
    gate.admit(&r.headers()?, &r.body, store, NOW, mono)
        .map(|e| e.keyid.clone())
}

#[test]
fn the_gate_spends_nonces_and_limits_only_for_authenticated_requests() {
    let mut gate = MintGate::new();
    let store = active();
    let mut bad = req(1, NOW, &NONCE, b"");
    bad.sig = sign(&key(2), &bad.keyid, NOW, &NONCE, b"");
    for _ in 0..(HOST_BURST + 2) {
        assert_eq!(admit(&mut gate, &bad, &store, 0), UNAUTH);
    }
    let good = req(1, NOW, &NONCE, b"");
    assert!(admit(&mut gate, &good, &store, 0).is_ok());
    assert_eq!(admit(&mut gate, &good, &store, 0), UNAUTH, "replay");
    for i in 1..HOST_BURST {
        assert!(admit(&mut gate, &req(1, NOW, &[i as u8; 16], b""), &store, 0).is_ok());
    }
    let r = req(1, NOW, &[99; 16], b"");
    assert_eq!(admit(&mut gate, &r, &store, 0), Err(MintError::RateLimited));
    let revoked = vec![enrolment(1, EnrolStatus::Revoked)];
    assert_eq!(admit(&mut gate, &r, &revoked, 0), UNAUTH);
}

#[test]
fn a_rate_limited_request_never_occupies_a_nonce_slot() {
    let mut gate = MintGate::new();
    let store = active();
    for i in 0..HOST_BURST {
        admit(&mut gate, &req(1, NOW, &[i as u8; 16], b""), &store, 0).unwrap();
    }
    let flooded = req(1, NOW, &[200; 16], b"");
    for _ in 0..20 {
        assert_eq!(
            admit(&mut gate, &flooded, &store, 0),
            Err(MintError::RateLimited)
        );
    }
    // Had any attempt stored the nonce, this would now be a replay.
    assert!(admit(&mut gate, &flooded, &store, HOST_REFILL_SECS).is_ok());
}

#[test]
fn a_replay_spends_no_rate_limit_token() {
    let mut gate = MintGate::new();
    let store = active();
    let first = req(1, NOW, &[1; 16], b"");
    admit(&mut gate, &first, &store, 0).unwrap();
    for _ in 0..30 {
        assert_eq!(admit(&mut gate, &first, &store, 0), UNAUTH);
    }
    for i in 2..=HOST_BURST {
        assert!(
            admit(&mut gate, &req(1, NOW, &[i as u8; 16], b""), &store, 0).is_ok(),
            "{i}"
        );
    }
    let over = req(1, NOW, &[99; 16], b"");
    assert_eq!(
        admit(&mut gate, &over, &store, 0),
        Err(MintError::RateLimited)
    );
}

#[test]
fn one_key_can_hold_only_its_share_of_the_nonce_cache() {
    let mut c = NonceCache::new(NONCE_PER_KEY_CAP * 2 + 1, NONCE_PER_KEY_CAP, NONCE_TTL_SECS);
    for i in 0..NONCE_PER_KEY_CAP {
        assert_eq!(c.insert("flood", &i.to_be_bytes(), 0), Ok(()));
    }
    assert_eq!(c.insert("flood", b"more", 0), Err(MintError::RateLimited));
    assert_eq!(
        c.insert("other", b"n", 0),
        Ok(()),
        "another key still has room"
    );
    assert_eq!(
        c.check_unseen("flood", &0usize.to_be_bytes(), 1),
        Err(MintError::Unauthorized)
    );
    assert_eq!(c.check_unseen("flood", b"fresh", 1), Ok(()));
    assert_eq!(
        c.insert("flood", b"more", NONCE_TTL_SECS),
        Ok(()),
        "room returns on expiry"
    );
}

#[test]
fn a_host_that_floods_leaves_other_hosts_able_to_mint() {
    let mut gate = MintGate::new();
    let store = vec![
        enrolment(1, EnrolStatus::Active),
        enrolment(2, EnrolStatus::Active),
    ];
    let mut ok = 0;
    for i in 0..200u8 {
        match admit(&mut gate, &req(1, NOW, &[i; 16], b""), &store, 0) {
            Ok(_) => ok += 1,
            Err(e) => assert_eq!(e, MintError::RateLimited),
        }
    }
    assert_eq!(ok, HOST_BURST);
    assert!(admit(&mut gate, &req(2, NOW, &[1; 16], b""), &store, 0).is_ok());
}

#[test]
fn a_backward_wall_clock_step_locks_nothing_out() {
    let mut gate = MintGate::new();
    let store = active();
    for i in 0..HOST_BURST {
        let r = req(1, NOW, &[i as u8; 16], b"");
        gate.admit(&r.headers().unwrap(), &r.body, &store, NOW, 0)
            .unwrap();
    }
    // The wall clock jumps back 1000 s while the monotonic clock moves on 10 s.
    let back = NOW - 1000;
    let r = req(1, back, &[50; 16], b"");
    let h = r.headers().unwrap();
    assert!(
        gate.admit(&h, &r.body, &store, back, HOST_REFILL_SECS)
            .is_ok()
    );
    let again = req(1, back, &[51; 16], b"");
    let h = again.headers().unwrap();
    assert_eq!(
        gate.admit(&h, &again.body, &store, back, HOST_REFILL_SECS)
            .err(),
        Some(MintError::RateLimited)
    );
    assert!(
        gate.admit(&h, &again.body, &store, back, 2 * HOST_REFILL_SECS)
            .is_ok()
    );
    // And nonces expire on the monotonic clock whatever the wall clock did.
    let old = req(1, back, &[0; 16], b"");
    assert!(admit_at(&mut gate, &old, &store, back, NONCE_TTL_SECS + 1).is_ok());
}

fn admit_at(
    g: &mut MintGate,
    r: &Req,
    s: &[Enrolment],
    wall: u64,
    mono: u64,
) -> Result<String, MintError> {
    g.admit(&r.headers()?, &r.body, s, wall, mono)
        .map(|e| e.keyid.clone())
}

#[test]
fn the_monotonic_clock_starts_near_zero_and_never_goes_back() {
    let c = MonoClock::new();
    let (a, b) = (c.secs(), c.secs());
    assert!(a <= 1 && b >= a);
}

#[test]
fn an_undecodable_stored_pubkey_is_internal_not_unauthorized() {
    let r = req(1, NOW, &NONCE, b"");
    for pubkey in ["!!!", "AAAA", ""] {
        let e = Enrolment {
            pubkey: pubkey.into(),
            ..enrolment(1, EnrolStatus::Active)
        };
        assert_eq!(check(&r, &[e], NOW), Err(MintError::Internal));
    }
}
