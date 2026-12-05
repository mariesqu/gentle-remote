use std::{cell::Cell, rc::Rc};

use gentle_remote_e2ee::{Transport, relay_host_id};
use gentle_remote_pairing::{
    Clock, InviteError, InviteStore, OfferError, PairingOffer, RelayOffer, Scope,
    parse_pairing_code,
};

// Orca-shaped fixture. Field order is the zod shape order in
// src/shared/remote-runtime/pairing/mobile-relay-pairing-offer.ts:47-59 (relay fields,
// then inviteExpiresAt at :64) and :77-88 (top level); the JSON is stringified, base64url
// encoded without padding and prefixed `orca://pair?code=` (pairing.ts:9-19).
const FIXTURE_JSON: &str = r#"{"v":2,"endpoint":"wss://127.0.0.1:6768","deviceToken":"dev-token","publicKeyB64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","scope":"mobile","relay":{"v":1,"directorUrl":"https://director.example","cellUrl":"https://cell1.example:8443","assignmentEpoch":7,"relayHostId":"Zmh6rfhivXdsj8GL","inviteToken":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","e2eeFraming":2,"inviteExpiresAt":1800000300000}}"#;
const FIXTURE_CODE: &str = "eyJ2IjoyLCJlbmRwb2ludCI6IndzczovLzEyNy4wLjAuMTo2NzY4IiwiZGV2aWNlVG9rZW4iOiJkZXYtdG9rZW4iLCJwdWJsaWNLZXlCNjQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBPSIsInNjb3BlIjoibW9iaWxlIiwicmVsYXkiOnsidiI6MSwiZGlyZWN0b3JVcmwiOiJodHRwczovL2RpcmVjdG9yLmV4YW1wbGUiLCJjZWxsVXJsIjoiaHR0cHM6Ly9jZWxsMS5leGFtcGxlOjg0NDMiLCJhc3NpZ25tZW50RXBvY2giOjcsInJlbGF5SG9zdElkIjoiWm1oNnJmaGl2WGRzajhHTCIsImludml0ZVRva2VuIjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSIsImUyZWVGcmFtaW5nIjoyLCJpbnZpdGVFeHBpcmVzQXQiOjE4MDAwMDAzMDAwMDB9fQ";
const NOW: u64 = 1_800_000_000_000;
const TOKEN43: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn fixture_offer() -> PairingOffer {
    let mut o = PairingOffer::new(
        "wss://127.0.0.1:6768".into(),
        "dev-token".into(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        Some(RelayOffer::new(
            "https://director.example".into(),
            "https://cell1.example:8443".into(),
            7,
            "Zmh6rfhivXdsj8GL".into(),
            TOKEN43.into(),
            1_800_000_300_000,
        )),
    );
    o.scope = Some(Scope::Mobile);
    o
}

fn decode_with(json: &str) -> Result<PairingOffer, OfferError> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let code = URL_SAFE_NO_PAD.encode(json);
    parse_pairing_code(&format!("orca://pair?code={code}"), NOW)
}

#[test]
fn fixture_host_id_matches_e2ee_derivation() {
    assert_eq!(relay_host_id(&[0u8; 32]), "Zmh6rfhivXdsj8GL");
}

#[test]
fn encodes_byte_identical_to_orca() {
    let url = fixture_offer().encode().unwrap();
    assert_eq!(url, format!("orca://pair?code={FIXTURE_CODE}"));
}

#[test]
fn parses_orca_fixture_in_every_accepted_shape() {
    let want = fixture_offer();
    for input in [
        format!("orca://pair?code={FIXTURE_CODE}"),
        format!("orca://pair/?code={FIXTURE_CODE}"),
        format!("ORCA://PAIR?code={FIXTURE_CODE}"),
        format!("  {FIXTURE_CODE}  "),
        format!("{FIXTURE_CODE}=="),
    ] {
        assert_eq!(parse_pairing_code(&input, NOW).unwrap(), want, "{input}");
    }
}

#[test]
fn fixture_json_is_what_encode_serialises() {
    assert_eq!(decode_with(FIXTURE_JSON).unwrap(), fixture_offer());
}

#[test]
fn rejects_non_pairing_urls_and_garbage() {
    for input in [
        format!("orca://pairing?code={FIXTURE_CODE}"),
        format!("orca://pair/x?code={FIXTURE_CODE}"),
        format!("https://pair?code={FIXTURE_CODE}"),
        "orca://pair".to_string(),
        String::new(),
        "!!!".to_string(),
        "A".to_string(),
    ] {
        assert!(parse_pairing_code(&input, NOW).is_err(), "{input}");
    }
}

#[test]
fn rejects_what_the_orca_schema_rejects() {
    let f = FIXTURE_JSON;
    let cases = [
        f.replacen(r#""v":2"#, r#""v":1"#, 1),
        f.replace(r#""scope":"mobile""#, r#""scope":"runtime""#),
        f.replace(r#""e2eeFraming":2"#, r#""e2eeFraming":1"#),
        f.replace("1800000300000", "1799999999999"),
        f.replace("1800000300000", "1800000700000"),
        f.replace("https://director.example", "http://director.example"),
        f.replace("https://cell1.example:8443", "https://cell1.example/"),
        f.replace("https://cell1.example:8443", "https://Cell1.example:8443"),
        f.replace(r#""assignmentEpoch":7"#, r#""assignmentEpoch":-1"#),
        f.replace(TOKEN43, "AAAA"),
        f.replace("Zmh6rfhivXdsj8GL", "short"),
        f.replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=",
        ),
        f.replace(r#""deviceToken":"dev-token""#, r#""deviceToken":"""#),
    ];
    for c in cases {
        assert!(decode_with(&c).is_err(), "{c}");
    }
}

#[test]
fn accepts_the_expiry_skew_leeway_and_ignores_unknown_fields() {
    let edge = FIXTURE_JSON.replace("1800000300000", "1800000630000");
    assert!(decode_with(&edge).is_ok());
    let extra = FIXTURE_JSON.replacen(r#""v":2,"#, r#""v":2,"hostDescriptor":{"x":1},"#, 1);
    assert_eq!(decode_with(&extra).unwrap(), fixture_offer());
}

#[test]
fn debug_redacts_tokens() {
    let shown = format!("{:?}", fixture_offer());
    assert!(!shown.contains("dev-token") && !shown.contains(TOKEN43));
    assert!(shown.contains("redacted"));
}

#[derive(Clone)]
struct TestClock(Rc<Cell<u64>>);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}

fn store(cap: usize) -> (InviteStore<TestClock>, Rc<Cell<u64>>) {
    let t = Rc::new(Cell::new(1_000));
    (InviteStore::new(TestClock(t.clone()), cap), t)
}

const TTL: u64 = 60_000;

#[test]
fn token_is_43_char_base64url_unique_and_redacted() {
    let (mut s, _) = store(8);
    let a = s.issue(Transport::Direct, TTL).unwrap();
    let b = s.issue(Transport::Direct, TTL).unwrap();
    assert_eq!(a.token.len(), 43);
    assert!(
        a.token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );
    assert_ne!(a.token, b.token);
    assert_eq!(a.expires_at_ms, 61_000);
    assert!(!format!("{a:?}").contains(&a.token));
}

#[test]
fn single_use_and_unknown_tokens_are_invalid() {
    let (mut s, _) = store(8);
    let i = s.issue(Transport::Direct, TTL).unwrap();
    assert_eq!(
        s.consume("nope", &Transport::Direct, [1; 32]).unwrap_err(),
        InviteError::Invalid
    );
    assert_eq!(
        s.consume(TOKEN43, &Transport::Direct, [1; 32]).unwrap_err(),
        InviteError::Invalid
    );
    assert!(s.consume(&i.token, &Transport::Direct, [1; 32]).is_ok());
    assert_eq!(
        s.consume(&i.token, &Transport::Direct, [1; 32])
            .unwrap_err(),
        InviteError::Invalid
    );
    assert_eq!(
        s.consume(&i.token, &Transport::Direct, [2; 32])
            .unwrap_err(),
        InviteError::Invalid
    );
}

#[test]
fn expiry_is_enforced_with_the_injected_clock() {
    let (mut s, t) = store(8);
    let i = s.issue(Transport::Direct, TTL).unwrap();
    t.set(61_000);
    assert_eq!(
        s.consume(&i.token, &Transport::Direct, [1; 32])
            .unwrap_err(),
        InviteError::Expired
    );
    assert_eq!(
        s.consume(&i.token, &Transport::Direct, [1; 32])
            .unwrap_err(),
        InviteError::Invalid
    );
    let j = s.issue(Transport::Direct, TTL).unwrap();
    t.set(61_000 + TTL - 1);
    assert!(s.consume(&j.token, &Transport::Direct, [1; 32]).is_ok());
}

#[test]
fn ttl_is_bounded_like_orca() {
    let (mut s, _) = store(8);
    assert_eq!(s.issue(Transport::Direct, 0).unwrap_err(), InviteError::Ttl);
    assert_eq!(
        s.issue(Transport::Direct, 600_001).unwrap_err(),
        InviteError::Ttl
    );
    assert!(s.issue(Transport::Direct, 600_000).is_ok());
}

#[test]
fn store_is_bounded_and_reclaims_expired_entries() {
    let (mut s, t) = store(2);
    s.issue(Transport::Direct, TTL).unwrap();
    s.issue(Transport::Direct, TTL).unwrap();
    assert_eq!(
        s.issue(Transport::Direct, TTL).unwrap_err(),
        InviteError::Full
    );
    t.set(1_000 + TTL);
    assert!(s.issue(Transport::Direct, TTL).is_ok());
}

#[test]
fn invite_is_consumed_only_on_the_channel_it_was_offered_on() {
    let (mut s, _) = store(8);
    let relay = Transport::Relay("Zmh6rfhivXdsj8GL".into());
    let other = Transport::Relay("AAAAAAAAAAAAAAAA".into());
    let i = s.issue(relay.clone(), TTL).unwrap();
    assert_eq!(
        s.consume(&i.token, &other, [9; 32]).unwrap_err(),
        InviteError::WrongChannel
    );
    assert_eq!(
        s.consume(&i.token, &Transport::Direct, [9; 32])
            .unwrap_err(),
        InviteError::WrongChannel
    );
    // A foreign-channel attempt does not burn the invite.
    let g = s.consume(&i.token, &relay, [7; 32]).unwrap();
    assert_eq!(g.transport, relay);
    assert_eq!(g.transcript_hash, [7; 32]);
}
