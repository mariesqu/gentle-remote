//! The pure mint-request verifier: headers, canonical message, signature, skew, nonces, limits.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_issuer::{
    EnrolStatus, Enrolment,
    mint_auth::{
        CACHE_FULL_LOG, CACHE_FULL_RETRY_AFTER_SECS, Clocks, GLOBAL_BURST, GLOBAL_REFILL_SECS,
        HOST_BURST, HOST_REFILL_SECS, MintError, MintGate, NONCE_PER_KEY_CAP, NONCE_TTL_SECS,
        NonceCache, RateLimiter, SKEW_SECS, SignedHeaders, Stamp, SystemClocks, authenticate,
        canonical_message, keyid_of,
    },
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::Value;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::SeqCst},
};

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

fn st(n: u64) -> Stamp {
    Stamp { mono: n, wall: n }
}

#[test]
fn nonces_replay_expire_and_saturate_without_evicting_live_ones() {
    let mut c = NonceCache::new(2, 2, NONCE_TTL_SECS);
    assert_eq!(c.insert("k", b"n1", st(100), 100), Ok(()));
    assert_eq!(
        c.insert("k", b"n1", st(101), 101),
        Err(MintError::Unauthorized)
    );
    assert_eq!(
        c.insert("other", b"n1", st(101), 101),
        Ok(()),
        "scoped per key"
    );
    assert_eq!(
        c.insert("k", b"n2", st(102), 102),
        Err(MintError::CacheFull)
    );
    assert_eq!(
        c.insert("k", b"n1", st(102), 102),
        Err(MintError::Unauthorized)
    );
    assert_eq!(c.insert("k", b"n2", st(100 + NONCE_TTL_SECS), 250), Ok(()));
    assert_eq!(c.insert("k", b"n1", st(101 + NONCE_TTL_SECS), 251), Ok(()));
}

#[test]
fn a_nonce_outlives_its_monotonic_ttl_while_its_timestamp_could_still_pass_skew() {
    // Per-key cap 2. Both nonces carry timestamp 1000, so they must be kept until wall > 1060.
    let mut c = NonceCache::new(10, 2, NONCE_TTL_SECS);
    let at = |mono, wall| Stamp { mono, wall };
    c.insert("k", b"a", at(0, 1000), 1000).unwrap();
    c.insert("k", b"b", at(0, 1000), 1000).unwrap();
    // The wall clock stepped back: 10 000 monotonic seconds later it reads 900.
    let later = at(10_000, 900);
    assert_eq!(
        c.check_unseen("k", b"a", later),
        Err(MintError::Unauthorized)
    );
    // They still count toward the caps, and a full cache refuses instead of evicting.
    assert_eq!(c.has_room("k", later), Err(MintError::CacheFull));
    assert_eq!(c.insert("k", b"c", later, 900), Err(MintError::CacheFull));
    assert_eq!(
        c.check_unseen("k", b"a", later),
        Err(MintError::Unauthorized),
        "not evicted"
    );
    assert_eq!(c.has_room("other", later), Ok(()));
    // Once the wall clock is past timestamp + skew they go.
    let released = at(10_001, 1000 + SKEW_SECS + 1);
    assert_eq!(c.check_unseen("k", b"a", released), Ok(()));
    assert_eq!(c.has_room("k", released), Ok(()));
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
    assert_eq!(l.check("fresh", 5000), Err(MintError::GlobalLimited));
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

/// Clocks a test moves by hand.
#[derive(Clone)]
struct Fake(Arc<[AtomicU64; 2]>);

impl Fake {
    fn set(&self, wall: u64, mono: u64) {
        self.0[0].store(wall, SeqCst);
        self.0[1].store(mono, SeqCst);
    }
}

impl Clocks for Fake {
    fn wall(&self) -> u64 {
        self.0[0].load(SeqCst)
    }
    fn mono(&self) -> u64 {
        self.0[1].load(SeqCst)
    }
}

fn gate() -> (MintGate<Fake>, Fake) {
    let clock = Fake(Arc::new([AtomicU64::new(NOW), AtomicU64::new(0)]));
    (MintGate::with_clocks(clock.clone()), clock)
}

fn admit(g: &mut MintGate<Fake>, r: &Req, store: &[Enrolment]) -> Result<String, MintError> {
    g.admit(&r.headers()?, &r.body, store)
        .map(|e| e.keyid.clone())
}

fn nreq(seed: u8, ts: u64, n: u8) -> Req {
    req(seed, ts, &[n; 16], b"")
}

#[test]
fn the_gate_spends_nonces_and_limits_only_for_authenticated_requests() {
    let (mut g, _) = gate();
    let store = active();
    let mut bad = req(1, NOW, &NONCE, b"");
    bad.sig = sign(&key(2), &bad.keyid, NOW, &NONCE, b"");
    for _ in 0..(HOST_BURST + 2) {
        assert_eq!(admit(&mut g, &bad, &store), UNAUTH);
    }
    let good = req(1, NOW, &NONCE, b"");
    assert!(admit(&mut g, &good, &store).is_ok());
    assert_eq!(admit(&mut g, &good, &store), UNAUTH, "replay");
    for i in 1..HOST_BURST {
        assert!(admit(&mut g, &nreq(1, NOW, i as u8), &store).is_ok());
    }
    let r = nreq(1, NOW, 99);
    assert_eq!(admit(&mut g, &r, &store), Err(MintError::RateLimited));
    let revoked = vec![enrolment(1, EnrolStatus::Revoked)];
    assert_eq!(admit(&mut g, &r, &revoked), UNAUTH);
}

#[test]
fn a_rate_limited_request_never_occupies_a_nonce_slot() {
    let (mut g, clock) = gate();
    let store = active();
    for i in 0..HOST_BURST {
        admit(&mut g, &nreq(1, NOW, i as u8), &store).unwrap();
    }
    let flooded = nreq(1, NOW, 200);
    for _ in 0..20 {
        assert_eq!(admit(&mut g, &flooded, &store), Err(MintError::RateLimited));
    }
    clock.set(NOW, HOST_REFILL_SECS);
    assert!(admit(&mut g, &flooded, &store).is_ok(), "no slot was taken");
}

#[test]
fn a_replay_spends_no_rate_limit_token() {
    let (mut g, _) = gate();
    let store = active();
    let first = nreq(1, NOW, 1);
    admit(&mut g, &first, &store).unwrap();
    for _ in 0..30 {
        assert_eq!(admit(&mut g, &first, &store), UNAUTH);
    }
    for i in 2..=HOST_BURST {
        assert!(admit(&mut g, &nreq(1, NOW, i as u8), &store).is_ok(), "{i}");
    }
    assert_eq!(
        admit(&mut g, &nreq(1, NOW, 99), &store),
        Err(MintError::RateLimited)
    );
}

#[test]
fn a_saturated_nonce_cache_refuses_without_spending_a_token() {
    let clock = Fake(Arc::new([AtomicU64::new(NOW), AtomicU64::new(0)]));
    let mut g = MintGate::with_parts(clock.clone(), NonceCache::new(2, 2, NONCE_TTL_SECS));
    let store = active();
    admit(&mut g, &nreq(1, NOW, 1), &store).unwrap();
    admit(&mut g, &nreq(1, NOW, 2), &store).unwrap();
    let host = &store[0].relay_host_id;
    let left = g.host_tokens(host).unwrap();
    assert_eq!(left, HOST_BURST - 2);
    for i in 3..30 {
        assert_eq!(
            admit(&mut g, &nreq(1, NOW, i), &store),
            Err(MintError::CacheFull)
        );
    }
    assert_eq!(
        g.host_tokens(host),
        Some(left),
        "429 from the cache spent nothing"
    );
}

#[test]
fn one_key_can_hold_only_its_share_of_the_nonce_cache() {
    let mut c = NonceCache::new(NONCE_PER_KEY_CAP * 2 + 1, NONCE_PER_KEY_CAP, NONCE_TTL_SECS);
    for i in 0..NONCE_PER_KEY_CAP {
        assert_eq!(c.insert("flood", &i.to_be_bytes(), st(0), 0), Ok(()));
    }
    assert_eq!(
        c.insert("flood", b"more", st(0), 0),
        Err(MintError::CacheFull)
    );
    assert_eq!(
        c.insert("other", b"n", st(0), 0),
        Ok(()),
        "another key still has room"
    );
    assert_eq!(
        c.check_unseen("flood", &0usize.to_be_bytes(), st(1)),
        Err(MintError::Unauthorized)
    );
    assert_eq!(c.check_unseen("flood", b"fresh", st(1)), Ok(()));
    let after = st(NONCE_TTL_SECS + SKEW_SECS + 1);
    assert_eq!(
        c.insert("flood", b"more", after, after.wall),
        Ok(()),
        "room returns on expiry"
    );
}

#[test]
fn a_host_that_floods_leaves_other_hosts_able_to_mint() {
    let (mut g, _) = gate();
    let store = vec![
        enrolment(1, EnrolStatus::Active),
        enrolment(2, EnrolStatus::Active),
    ];
    let mut ok = 0;
    for i in 0..200u8 {
        match admit(&mut g, &nreq(1, NOW, i), &store) {
            Ok(_) => ok += 1,
            Err(e) => assert_eq!(e, MintError::RateLimited),
        }
    }
    assert_eq!(ok, HOST_BURST);
    assert!(admit(&mut g, &nreq(2, NOW, 1), &store).is_ok());
}

#[test]
fn a_captured_request_stays_refused_after_a_backward_wall_step_and_a_long_wait() {
    let (mut g, clock) = gate();
    let store = active();
    let captured = nreq(1, NOW, 7);
    clock.set(NOW + SKEW_SECS, 0); // admitted at the very end of its window
    assert!(admit(&mut g, &captured, &store).is_ok());
    // The wall clock steps back 90 s (the timestamp is acceptable again) and 150+ s pass.
    clock.set(NOW + SKEW_SECS - 90, NONCE_TTL_SECS + 1);
    assert_eq!(admit(&mut g, &captured, &store), UNAUTH, "replay");
    // Once the wall clock is past timestamp + skew it can no longer pass the skew check at all.
    clock.set(NOW + SKEW_SECS + 1, NONCE_TTL_SECS + 2);
    assert_eq!(admit(&mut g, &captured, &store), UNAUTH);
}

#[test]
fn a_backward_wall_clock_step_locks_nothing_out() {
    let (mut g, clock) = gate();
    let store = active();
    for i in 0..HOST_BURST {
        admit(&mut g, &nreq(1, NOW, i as u8), &store).unwrap();
    }
    // The wall clock jumps back 1000 s while the monotonic clock moves on 10 s.
    let back = NOW - 1000;
    clock.set(back, HOST_REFILL_SECS);
    assert!(admit(&mut g, &nreq(1, back, 50), &store).is_ok());
    assert_eq!(
        admit(&mut g, &nreq(1, back, 51), &store),
        Err(MintError::RateLimited)
    );
    clock.set(back, 2 * HOST_REFILL_SECS);
    assert!(admit(&mut g, &nreq(1, back, 51), &store).is_ok());
}

#[test]
fn the_default_gate_uses_the_system_clocks() {
    let c = SystemClocks::default();
    let (a, b) = (c.mono(), c.mono());
    assert!(a <= 1 && b >= a);
    let sys = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(c.wall().abs_diff(sys) <= 2);
    // A request stamped with the real time passes a gate nobody gave a clock.
    let mut gate = MintGate::new();
    let r = req(1, sys, &NONCE, b"");
    let h = r.headers().unwrap();
    assert!(gate.admit(&h, &r.body, &active()).is_ok());
    assert_eq!(
        gate.admit(&h, &r.body, &active()).err(),
        Some(MintError::Unauthorized)
    );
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

#[test]
fn entries_inserted_after_a_backward_step_expire_on_their_own_schedule() {
    let at = |mono, wall| Stamp { mono, wall };
    let mut c = NonceCache::new(100, 2, NONCE_TTL_SECS);
    c.insert("k", b"old", at(0, 1000), 1000).unwrap(); // held until the wall clock passes 1060
    c.insert("k", b"new", at(200, 900), 900).unwrap(); // the wall clock stepped back 100 s
    let later = at(400, 961); // "new" has met both conditions, "old" has not
    assert_eq!(c.check_unseen("k", b"new", later), Ok(()));
    assert_eq!(
        c.check_unseen("k", b"old", later),
        Err(MintError::Unauthorized)
    );
    // Per-key counts are exact: only "old" counts, so exactly one more fits.
    assert_eq!(c.insert("k", b"x", later, 961), Ok(()));
    assert_eq!(c.insert("k", b"y", later, 961), Err(MintError::CacheFull));
    // The wall clock catches up: "old" goes, "x" is still inside its monotonic TTL.
    let caught = at(500, 1061);
    assert_eq!(c.check_unseen("k", b"old", caught), Ok(()));
    assert_eq!(
        c.check_unseen("k", b"x", caught),
        Err(MintError::Unauthorized)
    );
    // Fully recovered: both slots are free again.
    let clear = at(600, 1100);
    assert_eq!(c.insert("k", b"p", clear, 1100), Ok(()));
    assert_eq!(c.insert("k", b"q", clear, 1100), Ok(()));
    assert_eq!(c.insert("k", b"r", clear, 1100), Err(MintError::CacheFull));
}

#[test]
fn a_host_minting_at_its_steady_rate_keeps_minting_through_a_backward_wall_step() {
    let (mut g, clock) = gate();
    let store = active();
    let mut n = 0u16;
    let mut mint = |g: &mut MintGate<Fake>, wall: u64, mono: u64| {
        clock.set(wall, mono);
        n += 1;
        let nonce: Vec<u8> = n.to_be_bytes().repeat(8);
        let r = req(1, wall, &nonce, b"");
        admit(g, &r, &store).unwrap_or_else(|e| panic!("mono {mono}: {e:?}"));
    };
    for _ in 0..HOST_BURST {
        mint(&mut g, NOW, 0);
    }
    for mono in (10..=140).step_by(10) {
        mint(&mut g, NOW + mono, mono);
    }
    // Back 1000 s: every earlier nonce stays held, newer ones expire on their own schedule.
    for mono in (150..=700).step_by(10) {
        mint(&mut g, NOW - 1000 + (mono - 150), mono);
    }
    // The wall clock is long past every held timestamp: the gate has fully recovered.
    for _ in 0..HOST_BURST {
        mint(&mut g, NOW + 200, 5000);
    }
}

#[test]
fn a_full_cache_has_its_own_error_and_a_pinned_log_line() {
    assert_eq!(CACHE_FULL_LOG, "mint nonce cache full; refusing");
    assert_ne!(MintError::CacheFull, MintError::RateLimited);
}

#[test]
fn each_refusal_says_how_long_until_it_can_clear() {
    assert_eq!(
        MintError::RateLimited.retry_after_secs(),
        Some(HOST_REFILL_SECS)
    );
    assert_eq!(
        MintError::GlobalLimited.retry_after_secs(),
        Some(GLOBAL_REFILL_SECS)
    );
    assert_eq!(
        MintError::CacheFull.retry_after_secs(),
        Some(CACHE_FULL_RETRY_AFTER_SECS)
    );
    assert_eq!(CACHE_FULL_RETRY_AFTER_SECS, 30);
    assert_eq!(MintError::Unauthorized.retry_after_secs(), None);
    assert_eq!(MintError::Internal.retry_after_secs(), None);
}

#[test]
fn a_captured_request_stays_refused_when_the_wall_clock_steps_back_after_its_nonce_expired() {
    let (mut g, clock) = gate();
    let store = active();
    let captured = nreq(1, NOW, 1);
    assert!(admit(&mut g, &captured, &store).is_ok()); // (mono 0, wall NOW)
    clock.set(NOW + 151, 151);
    // This scan discards the captured request's nonce (both its conditions are met).
    assert!(admit(&mut g, &nreq(1, NOW + 151, 2), &store).is_ok());
    // The wall clock steps back to the capture time; the timestamp passes the skew check again.
    clock.set(NOW, 152);
    assert_eq!(
        admit(&mut g, &captured, &store),
        UNAUTH,
        "replay after expiry and rollback"
    );
    assert_eq!(admit(&mut g, &captured, &store), UNAUTH);
}

#[test]
fn the_timestamp_floor_is_per_key_and_only_refuses_timestamps_at_or_below_it() {
    let (mut g, clock) = gate();
    let store = vec![
        enrolment(1, EnrolStatus::Active),
        enrolment(2, EnrolStatus::Active),
    ];
    admit(&mut g, &nreq(1, NOW, 1), &store).unwrap();
    clock.set(NOW + 151, 151);
    admit(&mut g, &nreq(1, NOW + 151, 2), &store).unwrap(); // discards key 1's first nonce
    clock.set(NOW, 152);
    // Key 1's floor is NOW: a fresh request at or below it is refused (a legitimate host whose
    // clock also rolled back waits until its timestamps pass the floor) ...
    assert_eq!(admit(&mut g, &nreq(1, NOW, 3), &store), UNAUTH);
    // ... one above it is admitted, and another key is unaffected.
    assert!(admit(&mut g, &nreq(1, NOW + 1, 4), &store).is_ok());
    assert!(admit(&mut g, &nreq(2, NOW, 5), &store).is_ok());
}

#[test]
fn the_floor_map_holds_one_entry_per_key_however_many_nonces_expire() {
    let mut c = NonceCache::new(10_000, 10_000, NONCE_TTL_SECS);
    let at = |t: u64| Stamp { mono: t, wall: t };
    for round in 0..3u64 {
        for key in ["a", "b", "c"] {
            for i in 0..30u64 {
                let t = 1000 + round * 1000 + i;
                c.insert(key, &t.to_be_bytes(), at(t), t).unwrap();
            }
        }
        // Everything inserted so far expires on the next scan.
        let later = at(1000 + round * 1000 + 500);
        assert_eq!(c.check_unseen("a", b"x", later), Ok(()));
        assert_eq!(c.floors_tracked(), 3, "round {round}");
    }
    assert_eq!(
        c.check_fresh("a", b"y", 1000, at(9000)),
        Err(MintError::Unauthorized)
    );
    assert_eq!(c.check_fresh("a", b"y", 3500, at(9000)), Ok(()));
}
