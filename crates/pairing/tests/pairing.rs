use std::{cell::Cell, rc::Rc};

use gentle_remote_e2ee::{
    Established, HostKeys, StaticHostKey, Transport, Zeroizing, relay_host_id, respond,
};
use gentle_remote_pairing::{
    Clock, InviteError, InviteStore, OfferError, PairingOffer, RelayOffer, Scope,
    parse_pairing_code,
};
use serde_json::Value;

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
    // Only the URL wrapper is Gentle's; the payload is Orca's v2 offer.
    let url = fixture_offer().encode().unwrap();
    assert_eq!(url, format!("gentle-remote://pair?code={FIXTURE_CODE}"));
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
    assert!(!format!("{a:?}").contains(a.token.as_str()));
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
    // An expired token reads exactly like a used or unknown one.
    for _ in 0..2 {
        assert_eq!(
            s.consume(&i.token, &Transport::Direct, [1; 32])
                .unwrap_err(),
            InviteError::Invalid
        );
    }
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
    assert_eq!(g.transport(), &relay);
    assert_eq!(g.transcript_hash(), &[7; 32]);
}

// ---- offer: helpers ----

const INPUT_MAX: usize = 128 * 1024 + 1024;
const CODE_MAX: usize = 128 * 1024;

fn fixture_value() -> Value {
    serde_json::from_str(FIXTURE_JSON).unwrap()
}

fn decode_value(v: &Value) -> Result<PairingOffer, OfferError> {
    decode_with(&v.to_string())
}

fn mutated(edit: impl FnOnce(&mut Value)) -> Result<PairingOffer, OfferError> {
    let mut v = fixture_value();
    edit(&mut v);
    decode_value(&v)
}

fn b64url(s: &str) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(s)
}

/// Fixture JSON padded with an ignored unknown field to exactly `len` bytes.
fn json_of_len(len: usize) -> String {
    let base = FIXTURE_JSON.replacen(r#""v":2,"#, r#""v":2,"pad":"","#, 1);
    let json = base.replacen(
        r#""pad":"""#,
        &format!(r#""pad":"{}""#, "x".repeat(len - base.len())),
        1,
    );
    assert_eq!(json.len(), len);
    json
}

// ---- note 1: numeric hosts ----

#[test]
fn hosts_ending_in_a_numeric_label_are_rejected() {
    // WHATWG parses these as IPv4 shorthand, so `new URL(v).origin` rewrites them.
    for host in [
        "1",
        "2130706433",
        "1.2.3",
        "example.1",
        "a.b.123",
        "0x7f",
        "foo.0x1f",
        "0x",
    ] {
        let url = format!("https://{host}");
        assert!(
            mutated(|v| v["relay"]["directorUrl"] = url.clone().into()).is_err(),
            "{url}"
        );
        assert!(
            mutated(|v| v["relay"]["cellUrl"] = format!("{url}:8443").into()).is_err(),
            "{url}:8443"
        );
    }
    for host in [
        "1example",
        "a1",
        "1.example",
        "0xg",
        "x0x7f",
        "example.com1",
    ] {
        let url = format!("https://{host}");
        assert!(
            mutated(|v| v["relay"]["directorUrl"] = url.clone().into()).is_ok(),
            "{url}"
        );
    }
}

// ---- note 2: masked invite token ----

#[test]
fn invite_token_must_be_43_url_safe_chars() {
    let token = |v: &mut Value, t: String| v["relay"]["inviteToken"] = t.into();
    for bad in [
        "AAAA".to_string(),
        "A".repeat(42),
        "A".repeat(44),
        format!("{}+", "A".repeat(42)),
        format!("{}=", "A".repeat(42)),
    ] {
        let mut v = fixture_value();
        let key_before = v["publicKeyB64"].clone();
        token(&mut v, bad.clone());
        assert_eq!(v["publicKeyB64"], key_before, "only the token changes");
        assert!(decode_value(&v).is_err(), "{bad}");
    }
    assert!(mutated(|v| token(v, format!("{}-_", "B".repeat(41)))).is_ok());
}

// ---- note 3: accepted and rejected shapes ----

#[test]
fn fragment_form_and_its_precedence_over_the_query() {
    let want = fixture_offer();
    for input in [
        format!("orca://pair#{FIXTURE_CODE}"),
        format!("orca://pair/#{FIXTURE_CODE}"),
        format!("orca://pair?code=#{FIXTURE_CODE}"),
        format!("orca://pair?other=1#{FIXTURE_CODE}"),
        format!("orca://pair?code={FIXTURE_CODE}#ignored"),
        format!("orca://pair?code={FIXTURE_CODE}&code=!!!"),
    ] {
        assert_eq!(parse_pairing_code(&input, NOW).unwrap(), want, "{input}");
    }
    // A non-empty query code wins over the fragment, as `searchParams.get('code')` does
    // (pairing.ts:50-54); an empty one falls through (an empty fragment is no code).
    assert!(parse_pairing_code(&format!("orca://pair?code=!!!#{FIXTURE_CODE}"), NOW).is_err());
    for input in ["orca://pair#", "orca://pair?code=#", "orca://pair?code="] {
        assert!(parse_pairing_code(input, NOW).is_err(), "{input}");
    }
}

#[test]
fn base64_alphabet_and_padding_follow_orca_normalisation() {
    // mobile-pairing-base64.ts:7 accepts `[A-Za-z0-9+/_-]+={0,2}`: both alphabets, with
    // or without padding; :15-16 re-pads and tolerates unused trailing bits.
    use base64::{Engine, engine::general_purpose::STANDARD};
    let json = FIXTURE_JSON.replacen(r#""v":2,"#, r#""v":2,"hostDescriptor":"??>>~~","#, 1);
    let std_code = STANDARD.encode(&json);
    assert!(
        std_code.contains('+') || std_code.contains('/'),
        "{std_code}"
    );
    let unpadded = std_code.trim_end_matches('=');
    let mixed = unpadded.replace('+', "-");
    for code in [
        std_code.as_str(),
        unpadded,
        b64url(&json).as_str(),
        mixed.as_str(),
    ] {
        assert_eq!(
            parse_pairing_code(code, NOW).unwrap(),
            fixture_offer(),
            "{code}"
        );
    }
    // The fixture code ends in 'Q' (low 4 bits unused); 'R' sets one: still accepted (:15).
    let tweaked = format!("{}R", &FIXTURE_CODE[..FIXTURE_CODE.len() - 1]);
    assert_eq!(parse_pairing_code(&tweaked, NOW).unwrap(), fixture_offer());
    // `={0,2}` only (:7): three or more padding characters, and padding mid-code, fail.
    for bad in ["===", "===="] {
        assert!(
            parse_pairing_code(&format!("{FIXTURE_CODE}{bad}"), NOW).is_err(),
            "{bad}"
        );
    }
    assert!(
        parse_pairing_code(
            &format!("{}={}", &FIXTURE_CODE[..8], &FIXTURE_CODE[8..]),
            NOW
        )
        .is_err()
    );
    assert!(parse_pairing_code(&format!("{FIXTURE_CODE}="), NOW).is_ok());
}

#[test]
fn input_and_code_size_ceilings_are_exact() {
    let pad = |n: usize| " ".repeat(n);
    let url = format!("orca://pair?code={FIXTURE_CODE}");
    let at = format!("{}{url}", pad(INPUT_MAX - url.len()));
    assert_eq!(at.len(), INPUT_MAX);
    assert_eq!(parse_pairing_code(&at, NOW).unwrap(), fixture_offer());
    assert!(parse_pairing_code(&format!(" {at}"), NOW).is_err());

    // 98304 JSON bytes encode to exactly CODE_MAX characters; one more byte is over.
    let at_code = b64url(&json_of_len(CODE_MAX / 4 * 3));
    assert_eq!(at_code.len(), CODE_MAX);
    assert_eq!(parse_pairing_code(&at_code, NOW).unwrap(), fixture_offer());
    let over = b64url(&json_of_len(CODE_MAX / 4 * 3 + 1));
    assert_eq!(over.len(), CODE_MAX + 2);
    assert!(parse_pairing_code(&over, NOW).is_err());
}

#[test]
fn each_field_length_ceiling_is_exact_on_its_own() {
    // (field, max). Only the field under test changes; relay is dropped for the key.
    let set = |v: &mut Value, f: &str, n: usize| v[f] = "x".repeat(n).into();
    for (f, max) in [
        ("endpoint", 16 * 1024),
        ("deviceToken", 64 * 1024),
        ("pairedDeviceId", 128),
    ] {
        assert!(mutated(|v| set(v, f, max)).is_ok(), "{f} at limit");
        assert!(mutated(|v| set(v, f, max + 1)).is_err(), "{f} over limit");
    }
    let key = |v: &mut Value, n: usize| {
        v.as_object_mut().unwrap().remove("relay");
        set(v, "publicKeyB64", n);
    };
    assert!(mutated(|v| key(v, 4 * 1024)).is_ok());
    assert!(mutated(|v| key(v, 4 * 1024 + 1)).is_err());
    // Relay URL ceiling is 2048 and counts the whole origin string.
    let url = |n: usize| format!("https://{}", "a".repeat(n - 8));
    assert!(mutated(|v| v["relay"]["directorUrl"] = url(2048).into()).is_ok());
    assert!(mutated(|v| v["relay"]["directorUrl"] = url(2049).into()).is_err());
}

#[test]
fn string_limits_count_utf16_code_units_like_js_length() {
    // U+1F600 is 1 char but 2 UTF-16 units: 8192 of them are exactly 16384 units.
    let emoji = |n: usize| "\u{1F600}".repeat(n);
    assert!(mutated(|v| v["endpoint"] = emoji(8192).into()).is_ok());
    assert!(mutated(|v| v["endpoint"] = emoji(8193).into()).is_err());
    assert!(mutated(|v| v["pairedDeviceId"] = emoji(64).into()).is_ok());
    assert!(mutated(|v| v["pairedDeviceId"] = emoji(65).into()).is_err());
    let over = PairingOffer::new(emoji(8193), "t".into(), "k".into(), None);
    assert!(over.encode().is_err());
}

#[test]
fn expiry_window_edges() {
    let at = |e: u64| mutated(|v| v["relay"]["inviteExpiresAt"] = e.into());
    assert!(at(NOW).is_err(), "equal to now");
    assert!(at(NOW + 1).is_ok(), "now + 1");
    assert!(at(NOW + 630_000).is_ok(), "upper edge");
    assert!(at(NOW + 630_001).is_err(), "upper edge + 1ms");
}

// ---- note 7: JSON strictness like the zod schema ----

#[test]
fn explicit_null_is_rejected_for_optional_fields() {
    assert!(mutated(|v| v["scope"] = Value::Null).is_err());
    assert!(mutated(|v| v["relay"] = Value::Null).is_err());
    assert!(mutated(|v| v["pairedDeviceId"] = Value::Null).is_err());
    // Absent is fine, and an unreadable hostDescriptor is still ignored.
    assert!(mutated(|v| drop(v.as_object_mut().unwrap().remove("scope"))).is_ok());
    assert!(mutated(|v| v["hostDescriptor"] = Value::Null).is_ok());
}

#[test]
fn duplicate_keys_are_rejected_everywhere() {
    let f = FIXTURE_JSON;
    for dup in [
        f.replacen(r#""v":2,"#, r#""v":2,"v":2,"#, 1),
        f.replacen(r#""v":1,"#, r#""v":1,"v":1,"#, 1),
        f.replacen(r#""v":2,"#, r#""v":2,"x":1,"x":2,"#, 1),
        f.replacen(r#""v":2,"#, r#""v":2,"x":{"a":1,"a":1},"#, 1),
        f.replacen(r#""v":2,"#, r#""v":2,"x":[{"a":1,"a":1}],"#, 1),
    ] {
        assert!(decode_with(&dup).is_err(), "{dup}");
    }
}

#[test]
fn integers_are_accepted_only_in_plain_form() {
    for bad in ["7.0", "7e0", "7E0", "-0", "0.7e1"] {
        let j = FIXTURE_JSON.replace(
            r#""assignmentEpoch":7"#,
            &format!(r#""assignmentEpoch":{bad}"#),
        );
        assert!(decode_with(&j).is_err(), "{bad}");
    }
    let j = FIXTURE_JSON.replace("1800000300000", "1.8000003e12");
    assert!(decode_with(&j).is_err());
    assert!(
        decode_with(&FIXTURE_JSON.replace(r#""assignmentEpoch":7"#, r#""assignmentEpoch":0"#))
            .is_ok()
    );
}

// ---- note 6, 8: grant bound to a real E2EE session ----

#[test]
fn grant_is_for_exactly_its_session() {
    let (mut s, _) = store(8);
    let i = s.issue(Transport::Direct, TTL).unwrap();
    let g = s.consume(&i.token, &Transport::Direct, [3; 32]).unwrap();
    assert!(g.is_for_session(&[3; 32]));
    assert!(!g.is_for_session(&[4; 32]));
    let mut one_bit = [3; 32];
    one_bit[31] ^= 1;
    assert!(!g.is_for_session(&one_bit));
}

fn vector(name: &str) -> Value {
    let p = format!(
        "{}/../e2ee/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn hex32(s: &str) -> [u8; 32] {
    let b: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    b.try_into().unwrap()
}

/// Real host-side handshake on a T1 vector. Returns the channel it arrived on too.
fn handshake(file: &str) -> (Established, StaticHostKey) {
    let v = vector(file);
    let i = &v["inputs"];
    let host = StaticHostKey::from_secret(Zeroizing::new(hex32(
        i["hostSecretKeyHex"].as_str().unwrap(),
    )));
    let channel = match i["relayHostId"].as_str() {
        Some(id) => Transport::Relay(id.to_owned()),
        None => Transport::Direct,
    };
    let hello = v["messages"]["helloJson"].as_str().unwrap();
    let est = respond(&host, hello.as_bytes(), &channel).unwrap();
    (est, host)
}

#[test]
fn invite_is_spent_by_a_real_e2ee_session_and_grant_binds_to_it() {
    let (est, host) = handshake("e2ee-v2-relay.json");
    let Transport::Relay(id) = est.transport.clone() else {
        panic!("relay vector")
    };
    assert_eq!(id, relay_host_id(&host.public_key()));

    let (mut s, _) = store(8);
    let i = s.issue(est.transport.clone(), TTL).unwrap();
    let g = s
        .consume(&i.token, &est.transport, est.transcript_hash)
        .unwrap();
    assert_eq!(g.transport(), &est.transport);
    assert!(g.is_for_session(&est.transcript_hash));

    // A different session (other channel, or same hello with another desktop nonce) differs.
    let (direct, _) = handshake("e2ee-v2-direct.json");
    let (renonced, _) = handshake("e2ee-v2-relay.json");
    for other in [direct.transcript_hash, renonced.transcript_hash] {
        assert_ne!(other, est.transcript_hash);
        assert!(!g.is_for_session(&other));
    }

    // A session on the direct channel cannot spend a relay invite, and does not burn it.
    let j = s.issue(est.transport.clone(), TTL).unwrap();
    assert_eq!(
        s.consume(&j.token, &direct.transport, direct.transcript_hash)
            .unwrap_err(),
        InviteError::WrongChannel
    );
    assert!(
        s.consume(&j.token, &est.transport, est.transcript_hash)
            .is_ok()
    );
}

// ---- note 9: no attempt limit; presentations never affect other invites ----

fn wrong(s: &mut InviteStore<TestClock>, on: &Transport, n: usize) {
    for k in 0..n {
        let guess = format!("{k:0>43}");
        assert_eq!(
            s.consume(&guess, on, [0; 32]).unwrap_err(),
            InviteError::Invalid
        );
    }
}

#[test]
fn junk_and_spent_presentations_never_affect_another_live_invite() {
    let (mut s, _) = store(8);
    let relay = Transport::Relay("Zmh6rfhivXdsj8GL".into());
    let live = s.issue(relay.clone(), TTL).unwrap();
    let spent = s.issue(relay.clone(), TTL).unwrap();
    assert!(s.consume(&spent.token, &relay, [2; 32]).is_ok());
    // The live token presented on another channel is refused and not spent, however often.
    let other = Transport::Relay("AAAAAAAAAAAAAAAA".into());
    for channel in [&other, &Transport::Direct] {
        for _ in 0..10 {
            assert_eq!(
                s.consume(&live.token, channel, [4; 32]).unwrap_err(),
                InviteError::WrongChannel
            );
        }
        wrong(&mut s, channel, 20);
    }
    wrong(&mut s, &relay, 50);
    for _ in 0..50 {
        assert_eq!(
            s.consume(&spent.token, &relay, [3; 32]).unwrap_err(),
            InviteError::Invalid
        );
        s.consume("not base64url!", &relay, [3; 32]).unwrap_err();
    }
    assert!(s.consume(&live.token, &relay, [1; 32]).is_ok());
}

#[test]
fn a_clock_at_the_top_of_the_u64_range_rejects_without_panicking() {
    // Out-of-domain clock values: the offer is long expired relative to them, so parsing must
    // reject cleanly (no overflow panic in the expiry window arithmetic).
    let url = fixture_offer().encode().unwrap();
    for now in [u64::MAX, u64::MAX - 1, u64::MAX - 600_000] {
        assert!(parse_pairing_code(&url, now).is_err(), "{now}");
    }
}

#[test]
fn canonical_ipv4_origins_are_accepted_and_other_numeric_hosts_rejected() {
    for host in [
        "127.0.0.1",
        "10.0.0.12",
        "0.0.0.0",
        "255.255.255.255",
        "1.2.3.4",
    ] {
        for url in [format!("https://{host}"), format!("https://{host}:8443")] {
            assert!(
                mutated(|v| v["relay"]["cellUrl"] = url.clone().into()).is_ok(),
                "{url}"
            );
        }
    }
    for host in [
        "1.2.3",
        "1.2.3.4.5",
        "01.2.3.4",
        "1.2.3.04",
        "1.2.3.256",
        "256.1.1.1",
        "1.2.3.0x4",
        "2130706433",
        "0x7f.0.0.1",
        "1.2.3.",
        "1..2.3",
        "00.1.2.3",
        "01.2.3.4:8443",
    ] {
        let url = format!("https://{host}");
        assert!(
            mutated(|v| v["relay"]["cellUrl"] = url.clone().into()).is_err(),
            "{url}"
        );
    }
    assert!(mutated(|v| v["relay"]["cellUrl"] = "https://127.0.0.1:443".into()).is_err());
}

#[test]
fn gentle_remote_scheme_is_strict_like_orca() {
    let want = fixture_offer();
    for input in [
        format!("gentle-remote://pair?code={FIXTURE_CODE}"),
        format!("gentle-remote://pair/?code={FIXTURE_CODE}"),
        format!("gentle-remote://pair#{FIXTURE_CODE}"),
        format!("gentle-remote://pair?code={FIXTURE_CODE}&code=!!!"),
        format!("GENTLE-REMOTE://PAIR?code={FIXTURE_CODE}"),
        format!("  gentle-remote://pair?code={FIXTURE_CODE}  "),
    ] {
        assert_eq!(parse_pairing_code(&input, NOW).unwrap(), want, "{input}");
    }
    for input in [
        format!("gentle-remote://pairing?code={FIXTURE_CODE}"),
        format!("gentle-remote://pair/x?code={FIXTURE_CODE}"),
        format!("gentle-remote://pair?code=!!!#{FIXTURE_CODE}"),
        "gentle-remote://pair".to_string(),
        "gentle-remote://".to_string(),
        "gentle-remote://pair#".to_string(),
        "gentle-remote://pair?code=".to_string(),
    ] {
        assert!(parse_pairing_code(&input, NOW).is_err(), "{input}");
    }
}
