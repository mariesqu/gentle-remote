//! E2EE v2 core against the golden vectors generated from pinned Orca 8e2fc87.
use gentle_remote_e2ee::{
    Error, Hello, HostKeys, Ready, SharedKey, StaticHostKey, Transport, Zeroizing,
    derive_session_keys, relay_host_id, respond, transcript,
};
use serde_json::Value;
use std::cell::Cell;

fn vector(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}
fn h32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
const FILES: [&str; 2] = ["e2ee-v2-direct.json", "e2ee-v2-relay.json"];

fn sk(b: [u8; 32]) -> StaticHostKey {
    StaticHostKey::from_secret(Zeroizing::new(b))
}
/// The transport of the channel the vector's hello arrived on.
fn channel(f: &str) -> Transport {
    match vector(f)["inputs"]["relayHostId"].as_str() {
        Some(id) => Transport::Relay(id.to_owned()),
        None => Transport::Direct,
    }
}

#[test]
fn vectors_reproduced_byte_for_byte() {
    for f in FILES {
        let v = vector(f);
        let (i, m) = (&v["inputs"], &v["messages"]);
        let hello = Hello::parse(m["helloJson"].as_str().unwrap().as_bytes()).unwrap();
        let ready = Ready::parse(m["readyJson"].as_str().unwrap().as_bytes()).unwrap();
        let (hsk, hpk) = (h32(&i["hostSecretKeyHex"]), h32(&i["hostPublicKeyHex"]));
        let (csk, cpk) = (h32(&i["clientSecretKeyHex"]), h32(&i["clientPublicKeyHex"]));
        ready.check_against(&hello, &hpk).unwrap();
        // HKDF input is nacl.box.before (HSalsa20-hashed), not raw X25519.
        let want = h32(&v["sharedSecret"]["deriveSharedKeyHex"]);
        assert_ne!(want, h32(&v["sharedSecret"]["x25519RawHex"]), "{f}");
        let client = SharedKey::box_before(&csk, &hpk).unwrap();
        let host = SharedKey::box_before(&hsk, &cpk).unwrap();
        assert_eq!(client.as_bytes(), &want, "{f}");
        assert_eq!(host.as_bytes(), &want, "{f}");
        let t = transcript(&hello, &ready);
        assert_eq!(
            hex::encode(&t),
            v["transcript"]["hex"].as_str().unwrap(),
            "{f}"
        );
        let (keys, hash) = derive_session_keys(&host, &hello, &ready);
        assert_eq!(
            hex::encode(hash),
            v["transcript"]["sha256Hex"].as_str().unwrap()
        );
        let ks = &v["keySchedule"];
        assert_eq!(
            keys.mobile_to_desktop(),
            &h32(&ks["mobileToDesktopKeyHex"]),
            "{f}"
        );
        assert_eq!(
            keys.desktop_to_mobile(),
            &h32(&ks["desktopToMobileKeyHex"]),
            "{f}"
        );
        assert_eq!(keys.session_id(), &h32(&ks["sessionIdHex"]), "{f}");
    }
}

#[test]
fn respond_builds_the_vector_ready() {
    for f in FILES {
        let v = vector(f);
        let (i, m) = (&v["inputs"], &v["messages"]);
        let host = sk(h32(&i["hostSecretKeyHex"]));
        let nonce = h32(&i["desktopNonceHex"]);
        let hello_json = m["helloJson"].as_str().unwrap().as_bytes();
        let out = respond(&host, hello_json, nonce, &channel(f)).unwrap();
        assert_eq!(out.transport, channel(f), "{f}");
        assert_eq!(
            serde_json::from_str::<Value>(&out.ready_json).unwrap(),
            m["ready"],
            "{f}"
        );
        let hash = hex::encode(out.transcript_hash);
        assert_eq!(hash, v["transcript"]["sha256Hex"].as_str().unwrap(), "{f}");
        let want = h32(&v["keySchedule"]["mobileToDesktopKeyHex"]);
        assert_eq!(out.keys.mobile_to_desktop(), &want, "{f}");
    }
}

fn hello_json(f: &str, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut h = vector(f)["messages"]["hello"].clone();
    edit(&mut h);
    serde_json::to_vec(&h).unwrap()
}

#[test]
fn legacy_and_unversioned_handshakes_are_rejected() {
    for edit in [
        (|h: &mut Value| h["v"] = 1.into()) as fn(&mut Value),
        |h| h["v"] = 3.into(),
        |h| drop(h.as_object_mut().unwrap().remove("v")),
    ] {
        let j = hello_json(FILES[1], edit);
        assert_eq!(Hello::parse(&j), Err(Error::Legacy));
    }
}

#[test]
fn malformed_hello_is_rejected() {
    type Edit = fn(&mut Value);
    let cases: [(&str, Edit); 8] = [
        ("extra key", |h| h["extra"] = 1.into()),
        ("missing key", |h| {
            drop(h.as_object_mut().unwrap().remove("capabilities"))
        }),
        ("wrong type", |h| h["type"] = "e2ee_ready".into()),
        ("non-canonical base64", |h| {
            h["clientNonceB64"] = "cHFyc3R1dnd4eXp7fH1+f4CBgoOEhYaHiImKi4yNjo9=".into()
        }),
        ("short key", |h| h["clientPublicKeyB64"] = "AAAA".into()),
        ("bad framing", |h| {
            h["capabilities"]["framing"] = serde_json::json!([1])
        }),
        ("bad relay id", |h| {
            h["context"]["relayHostId"] = "short".into()
        }),
        ("wrong initiator", |h| {
            h["context"]["initiator"] = "desktop".into()
        }),
    ];
    for (name, edit) in cases {
        let r = Hello::parse(&hello_json(FILES[1], edit));
        assert!(matches!(r, Err(Error::Malformed(_))), "{name}: {r:?}");
    }
    let direct_with_id = hello_json(FILES[0], |h| {
        h["context"]["relayHostId"] = "GutExPD1wgwE4-X9".into()
    });
    assert!(matches!(
        Hello::parse(&direct_with_id),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(Hello::parse(b"[]"), Err(Error::Malformed(_))));
}

#[test]
fn relay_id_must_match_host_key_and_echoes_must_match() {
    let v = vector(FILES[1]);
    let i = &v["inputs"];
    assert_eq!(
        relay_host_id(&h32(&i["hostPublicKeyHex"])),
        i["relayHostId"].as_str().unwrap()
    );
    let other = sk([7; 32]);
    let j = hello_json(FILES[1], |_| {});
    assert!(matches!(
        respond(&other, &j, [9; 32], &channel(FILES[1])),
        Err(Error::RelayHostMismatch)
    ));
    let host = sk(h32(&i["hostSecretKeyHex"]));
    let hello = Hello::parse(&j).unwrap();
    let out = respond(&host, &j, [9; 32], &channel(FILES[1])).unwrap();
    let mut ready = Ready::parse(out.ready_json.as_bytes()).unwrap();
    ready.check_against(&hello, &host.public_key()).unwrap();
    assert_eq!(
        ready.check_against(&hello, &[0; 32]),
        Err(Error::HostKeyMismatch)
    );
    ready.client_nonce[0] ^= 1;
    assert_eq!(
        ready.check_against(&hello, &host.public_key()),
        Err(Error::NonceEchoMismatch)
    );
}

#[test]
fn low_order_client_key_is_rejected() {
    let j = hello_json(FILES[0], |h| {
        h["clientPublicKeyB64"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()
    });
    let host = sk([7; 32]);
    assert!(matches!(
        respond(&host, &j, [9; 32], &Transport::Direct),
        Err(Error::WeakSharedKey)
    ));
}

#[test]
fn secrets_are_redacted_in_debug() {
    let host = sk([0xAB; 32]);
    let k = SharedKey::box_before(&[1; 32], &host.public_key()).unwrap();
    for s in [format!("{host:?}"), format!("{k:?}")] {
        assert!(s.contains("redacted"), "{s}");
        assert!(
            !s.contains("171") && !s.to_lowercase().contains("ab, ab"),
            "{s}"
        );
    }
    let out = respond(
        &host,
        &hello_json(FILES[0], |_| {}),
        [9; 32],
        &Transport::Direct,
    )
    .unwrap();
    assert!(format!("{:?}", out.keys).contains("redacted"));
}

/// The forward-secrecy hook: the handshake takes any `HostKeys`, so a future ephemeral
/// host key (a different `shared_key`) plugs in without touching the handshake.
struct Counting(StaticHostKey, Cell<u32>);
impl HostKeys for Counting {
    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }
    fn shared_key(&self, client: &[u8; 32]) -> Result<SharedKey, Error> {
        self.1.set(self.1.get() + 1);
        self.0.shared_key(client)
    }
}

#[test]
fn handshake_is_generic_over_host_keys() {
    let v = vector(FILES[0]);
    let host = Counting(sk(h32(&v["inputs"]["hostSecretKeyHex"])), Cell::new(0));
    let out = respond(
        &host,
        &hello_json(FILES[0], |_| {}),
        h32(&v["inputs"]["desktopNonceHex"]),
        &Transport::Direct,
    )
    .unwrap();
    assert_eq!(host.1.get(), 1);
    assert_eq!(
        out.keys.session_id(),
        &h32(&v["keySchedule"]["sessionIdHex"])
    );
}

fn ready_json(f: &str, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut r = vector(f)["messages"]["ready"].clone();
    edit(&mut r);
    serde_json::to_vec(&r).unwrap()
}

#[test]
fn ready_rejection_paths_return_specific_errors() {
    let m = |why| Err(Error::Malformed(why));
    assert_eq!(Ready::parse(b"{not json"), m("not a JSON object"));
    let legacy = ready_json(FILES[1], |r| r["v"] = 1.into());
    assert_eq!(Ready::parse(&legacy), Err(Error::Legacy));
    let sel = ready_json(FILES[1], |r| r["selection"]["framing"] = 1.into());
    assert_eq!(Ready::parse(&sel), m("unsupported selection"));
    let extra = ready_json(FILES[1], |r| r["extra"] = 1.into());
    assert_eq!(Ready::parse(&extra), m("unexpected or missing keys"));
    let b64 = ready_json(FILES[1], |r| {
        r["desktopNonceB64"] = "cHFyc3R1dnd4eXp7fH1+f4CBgoOEhYaHiImKi4yNjo9=".into()
    });
    assert_eq!(Ready::parse(&b64), m("not canonical base64 of 32 bytes"));
}

#[test]
fn check_against_rejects_a_context_that_differs_from_the_hello() {
    let hello = Hello::parse(&hello_json(FILES[1], |_| {})).unwrap();
    let ready = Ready::parse(&ready_json(FILES[0], |_| {})).unwrap();
    // Same host key and nonce echo, only the transport differs.
    let host_key = ready.desktop_public_key;
    let mut ready = ready;
    ready.client_nonce = hello.client_nonce;
    assert_eq!(
        ready.check_against(&hello, &host_key),
        Err(Error::Malformed("context differs from hello"))
    );
}

#[test]
fn respond_rejects_a_hello_claiming_another_transport_than_its_channel() {
    let v = vector(FILES[0]);
    let host = sk(h32(&v["inputs"]["hostSecretKeyHex"]));
    let direct = hello_json(FILES[0], |_| {});
    let relay = hello_json(FILES[1], |_| {});
    let relay_id = channel(FILES[1]);
    // Direct channel, relay claim; relay channel, direct claim.
    assert!(matches!(
        respond(&host, &relay, [9; 32], &Transport::Direct),
        Err(Error::TransportMismatch)
    ));
    let host_relay = sk(h32(&vector(FILES[1])["inputs"]["hostSecretKeyHex"]));
    assert!(matches!(
        respond(&host_relay, &direct, [9; 32], &relay_id),
        Err(Error::TransportMismatch)
    ));
}

#[test]
fn a_relay_hello_for_another_host_is_rejected_and_the_channel_check_wins() {
    let v = vector(FILES[1]);
    let host = sk(h32(&v["inputs"]["hostSecretKeyHex"]));
    let relay = hello_json(FILES[1], |_| {});
    // Relay hello on a relay channel whose relay id belongs to another host: the channel
    // check runs first, so the claim that disagrees with the channel is a TransportMismatch.
    let other_channel = Transport::Relay(relay_host_id(&[7; 32]));
    assert!(matches!(
        respond(&host, &relay, [9; 32], &other_channel),
        Err(Error::TransportMismatch)
    ));
    // Channel and hello agree, but both name another host's relay id: the host-key check
    // rejects it with RelayHostMismatch.
    let foreign_id = relay_host_id(&[7; 32]);
    let foreign = hello_json(FILES[1], |h| {
        h["context"]["relayHostId"] = foreign_id.clone().into()
    });
    assert!(matches!(
        respond(
            &host,
            &foreign,
            [9; 32],
            &Transport::Relay(foreign_id.clone())
        ),
        Err(Error::RelayHostMismatch)
    ));
}
