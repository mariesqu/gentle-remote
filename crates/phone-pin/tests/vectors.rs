//! Shared Rust/TypeScript vectors for the phone's registry pin (`docs/vectors/registry-pin.json`).
//!
//! `reference()` builds the vectors from deterministic keys (RFC 6979 signatures) with each
//! expectation written by hand, never derived from the code under test. One test checks the
//! checked-in file against a fresh generation, another runs every case in the file through
//! `phone-pin`, so the expectations are known to hold. The TypeScript verifier runs the same file.
//!
//! To regenerate after a deliberate change:
//! `cargo test -p gentle-remote-phone-pin --test vectors -- --ignored regenerate_vectors`
use gentle_remote_phone_pin::{Checked, Head, PIN_LEN, Pin, Refusal, Reply};
use gentle_remote_registry::{Record, RegistryError, signed_prefix};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/vectors/registry-pin.json"
);

fn sk(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

/// Record `counter` after `prev`, announcing `key`, signed by `signer` (low-S).
fn rec(counter: u64, prev: [u8; 32], key: &SigningKey, signer: &SigningKey) -> Record {
    rec_with(counter, prev, [counter as u8; 32], key, signer)
}

fn rec_with(
    counter: u64,
    prev: [u8; 32],
    devices: [u8; 32],
    key: &SigningKey,
    signer: &SigningKey,
) -> Record {
    let vk = *key.verifying_key();
    let sig: Signature = signer.sign(&signed_prefix(counter, &prev, &devices, &vk));
    Record {
        counter,
        prev,
        devices,
        key: vk,
        signature: sig.normalize_s().to_bytes().into(),
    }
}

/// `n` records, all announcing and signed by `key`.
fn chain(n: u64, key: &SigningKey) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for c in 1..=n {
        let prev = out.last().map_or([0; 32], |r| r.digest());
        out.push(rec(c, prev, key, key));
    }
    out
}

fn pin_of(r: &Record) -> Pin {
    Pin::from_pairing(&r.encode(), &r.digest()).unwrap()
}

fn hex(b: &[u8]) -> String {
    hex::encode(b)
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("a hex string")).unwrap()
}

fn head_of(r: &Record) -> Value {
    json!({"counter": r.counter, "digest": hex(&r.digest())})
}

fn done(p: &Pin) -> Value {
    json!({"result": "done", "pin": hex(&p.encode())})
}

fn more(p: &Pin) -> Value {
    json!({"result": "more", "pin": hex(&p.encode())})
}

fn refused(name: &str) -> Value {
    json!({"refusal": name})
}

fn refused_at(name: &str, index: usize) -> Value {
    json!({"refusal": name, "index": index})
}

/// One page of an extension check. `first` pages carry `pinned` (the record at the pin).
fn case(
    name: &str,
    first: bool,
    pin: &Pin,
    pinned: Option<&Record>,
    head: Value,
    records: &[Record],
    expect: Value,
) -> Value {
    json!({
        "name": name,
        "page": if first { "first" } else { "next" },
        "pin": hex(&pin.encode()),
        "pinned_record": pinned.map(|r| hex(&r.encode())),
        "reply": {
            "kind": "page",
            "head": head,
            "records": records.iter().map(|r| hex(&r.encode())).collect::<Vec<_>>(),
        },
        "expect": expect,
    })
}

fn pairing_reject(name: &str, record: &[u8], confirmed: &[u8; 32], refusal: &str) -> Value {
    json!({
        "name": name,
        "head_record": hex(record),
        "confirmed_digest": hex(confirmed),
        "refusal": refusal,
    })
}

fn reference() -> Value {
    let (k1, k2, k9) = (sk(1), sk(2), sk(9));
    let c = chain(6, &k1);
    // The registry key rotates at record 4: it announces k2 but is signed by k1; record 5 is k2's.
    let mut rot = chain(3, &k1);
    rot.push(rec(4, rot[2].digest(), &k2, &k1));
    rot.push(rec(5, rot[3].digest(), &k2, &k2));
    let rogue = chain(5, &k9);

    let golden = Pin {
        counter: 0x0102_0304,
        digest: [0xAB; 32],
        key: *k1.verifying_key(),
    };
    let pin_decode_reject = {
        let good = golden.encode();
        let mut wrong_version = good;
        wrong_version[0] = 2;
        let mut zero_version = good;
        zero_version[0] = 0;
        let mut off_curve = good;
        off_curve[42..].fill(0);
        let mut long = good.to_vec();
        long.push(0);
        json!([
            {"name": "version_2", "hex": hex(&wrong_version)},
            {"name": "version_0", "hex": hex(&zero_version)},
            {"name": "short", "hex": hex(&good[..PIN_LEN - 1])},
            {"name": "long", "hex": hex(&long)},
            {"name": "off_curve_key", "hex": hex(&off_curve)},
            {"name": "empty", "hex": ""},
        ])
    };

    let mut bad_sig = c[1].clone();
    bad_sig.signature[0] ^= 1;
    let mut high_s = c[1].clone();
    let sig = Signature::from_slice(&c[1].signature).unwrap();
    high_s.signature = Signature::from_scalars(sig.r().to_bytes(), (-*sig.s()).to_bytes())
        .unwrap()
        .to_bytes()
        .into();
    let mut bad_sig_second = c[2].clone();
    bad_sig_second.signature[0] ^= 1;
    let wrong_signer = rec(4, c[2].digest(), &k2, &k2);
    let prev_mismatch = rec(2, [5; 32], &k1, &k1);
    let forged_key = rec(1, [0; 32], &k9, &k9);
    let forged_digest = rec_with(1, [0; 32], [9; 32], &k1, &k1);

    let extension = vec![
        case(
            "extends_first_page",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&c[3]),
            &c[1..4],
            done(&pin_of(&c[3])),
        ),
        case(
            "head_equals_pin",
            true,
            &pin_of(&c[1]),
            Some(&c[1]),
            head_of(&c[1]),
            &[],
            done(&pin_of(&c[1])),
        ),
        case(
            "paged_first_page",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&c[5]),
            &c[1..3],
            more(&pin_of(&c[2])),
        ),
        case(
            "paged_next_page",
            false,
            &pin_of(&c[2]),
            None,
            head_of(&c[5]),
            &c[3..6],
            done(&pin_of(&c[5])),
        ),
        case(
            "rotation_by_old_key",
            true,
            &pin_of(&rot[2]),
            Some(&rot[2]),
            head_of(&rot[4]),
            &rot[3..5],
            done(&pin_of(&rot[4])),
        ),
        json!({
            "name": "unknown_since_is_invalid",
            "page": "first",
            "pin": hex(&pin_of(&c[0]).encode()),
            "pinned_record": null,
            "reply": {"kind": "invalid"},
            "expect": refused("UnknownSince"),
        }),
        case(
            "pinned_record_missing",
            true,
            &pin_of(&c[0]),
            None,
            head_of(&c[3]),
            &c[1..4],
            refused("PinnedRecordMissing"),
        ),
        case(
            "pinned_record_other_key",
            true,
            &pin_of(&c[0]),
            Some(&forged_key),
            head_of(&c[3]),
            &c[1..4],
            refused("PinnedRecordMismatch"),
        ),
        case(
            "pinned_record_other_digest",
            true,
            &pin_of(&c[0]),
            Some(&forged_digest),
            head_of(&c[3]),
            &c[1..4],
            refused("PinnedRecordMismatch"),
        ),
        case(
            "lower_counter",
            true,
            &pin_of(&c[2]),
            Some(&c[2]),
            head_of(&c[1]),
            &[],
            refused("LowerCounter"),
        ),
        case(
            "records_withheld",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&c[3]),
            &[],
            refused("RecordsWithheld"),
        ),
        case(
            "records_beyond_head",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&c[1]),
            &c[1..3],
            refused("BeyondHead"),
        ),
        case(
            "head_digest_mismatch",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            json!({"counter": 3, "digest": hex(&[7; 32])}),
            &c[1..3],
            refused("HeadDigestMismatch"),
        ),
        case(
            "bad_signature",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&bad_sig),
            std::slice::from_ref(&bad_sig),
            refused_at("Chain.BadSignature", 0),
        ),
        case(
            "bad_signature_second_record",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&bad_sig_second),
            &[c[1].clone(), bad_sig_second.clone()],
            refused_at("Chain.BadSignature", 1),
        ),
        case(
            "high_s",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&high_s),
            std::slice::from_ref(&high_s),
            refused_at("Chain.HighS", 0),
        ),
        case(
            "wrong_signer",
            true,
            &pin_of(&c[2]),
            Some(&c[2]),
            head_of(&wrong_signer),
            std::slice::from_ref(&wrong_signer),
            refused_at("Chain.WrongSigner", 0),
        ),
        case(
            "prev_mismatch",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&prev_mismatch),
            std::slice::from_ref(&prev_mismatch),
            refused_at("Chain.PrevMismatch", 0),
        ),
        case(
            "counter_gap",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&c[2]),
            &c[2..3],
            refused_at("Chain.CounterGap", 0),
        ),
        case(
            "next_page_counter_gap",
            false,
            &pin_of(&c[2]),
            None,
            head_of(&c[5]),
            &c[4..6],
            refused_at("Chain.CounterGap", 0),
        ),
        case(
            "rogue_chain_under_another_key",
            true,
            &pin_of(&c[0]),
            Some(&c[0]),
            head_of(&rogue[4]),
            &rogue[1..5],
            refused_at("Chain.PrevMismatch", 0),
        ),
    ];

    let head_record = c[2].encode();
    let mut bad_tag = head_record;
    bad_tag[0] ^= 1;
    let mut bad_point = head_record;
    bad_point[110] ^= 0xFF;
    let digest_of = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };

    json!({
        "description": "Phone registry pin vectors (docs/PROTOCOL.md, Registry head and phone pin). Generated by crates/phone-pin/tests/vectors.rs; all values are hex.",
        "pin_encoding": {
            "pin": {
                "counter": golden.counter,
                "digest": hex(&golden.digest),
                "key": hex(golden.key.to_sec1_point(false).as_bytes()),
            },
            "encoded": hex(&golden.encode()),
            "reject": pin_decode_reject,
        },
        "pairing": {
            "accept": {
                "head_record": hex(&head_record),
                "confirmed_digest": hex(&c[2].digest()),
                "pin": hex(&pin_of(&c[2]).encode()),
            },
            "reject": [
                pairing_reject("confirmed_digest_differs", &head_record, &[0; 32], "ConfirmedDigestMismatch"),
                pairing_reject("bad_tag", &bad_tag, &digest_of(&bad_tag), "BadRecord.BadTag"),
                pairing_reject("bad_length_short", &head_record[..232], &digest_of(&head_record[..232]), "BadRecord.BadLength"),
                pairing_reject("bad_point", &bad_point, &digest_of(&bad_point), "BadRecord.BadPoint"),
            ],
        },
        "extension": extension,
    })
}

fn registry_name(e: &RegistryError) -> (&'static str, Option<usize>) {
    match e {
        RegistryError::BadTag => ("BadTag", None),
        RegistryError::BadLength(_) => ("BadLength", None),
        RegistryError::BadPoint => ("BadPoint", None),
        RegistryError::WrongDomain => ("WrongDomain", None),
        RegistryError::Empty => ("Empty", None),
        RegistryError::CounterGap { index } => ("CounterGap", Some(*index)),
        RegistryError::PrevMismatch { index } => ("PrevMismatch", Some(*index)),
        RegistryError::WrongSigner { index } => ("WrongSigner", Some(*index)),
        RegistryError::BadSignature { index } => ("BadSignature", Some(*index)),
        RegistryError::HighS { index } => ("HighS", Some(*index)),
        RegistryError::AnchorMismatch => ("AnchorMismatch", None),
    }
}

/// The vector name of a refusal, and the record index of a chain error.
fn refusal_name(r: &Refusal) -> (String, Option<usize>) {
    let simple = |s: &str| (s.to_owned(), None);
    match r {
        Refusal::BadRecord(e) => (format!("BadRecord.{}", registry_name(e).0), None),
        Refusal::Chain(e) => {
            let (name, index) = registry_name(e);
            (format!("Chain.{name}"), index)
        }
        Refusal::ConfirmedDigestMismatch => simple("ConfirmedDigestMismatch"),
        Refusal::UnknownSince => simple("UnknownSince"),
        Refusal::PinnedRecordMissing => simple("PinnedRecordMissing"),
        Refusal::PinnedRecordMismatch => simple("PinnedRecordMismatch"),
        Refusal::LowerCounter => simple("LowerCounter"),
        Refusal::RecordsWithheld => simple("RecordsWithheld"),
        Refusal::BeyondHead => simple("BeyondHead"),
        Refusal::HeadDigestMismatch => simple("HeadDigestMismatch"),
    }
}

fn read_vectors() -> Value {
    let text = std::fs::read_to_string(PATH).expect("docs/vectors/registry-pin.json exists");
    serde_json::from_str(&text).unwrap()
}

#[test]
fn the_checked_in_vectors_match_a_fresh_generation() {
    assert!(
        read_vectors() == reference(),
        "docs/vectors/registry-pin.json is stale: run `cargo test -p gentle-remote-phone-pin \
         --test vectors -- --ignored regenerate_vectors` and review the diff"
    );
}

#[test]
#[ignore = "writes docs/vectors/registry-pin.json"]
fn regenerate_vectors() {
    let mut text = serde_json::to_string_pretty(&reference()).unwrap();
    text.push('\n');
    std::fs::write(PATH, text).unwrap();
}

fn assert_refusal(expect: &Value, got: &Refusal, name: &str) {
    let (refusal, index) = refusal_name(got);
    assert_eq!(expect["refusal"], refusal, "{name}");
    assert_eq!(
        expect.get("index").and_then(Value::as_u64),
        index.map(|i| i as u64),
        "{name}"
    );
}

#[test]
fn every_vector_case_holds_through_phone_pin() {
    let v = read_vectors();

    // Pin encoding: the golden bytes, the round trip and every rejected encoding.
    let enc = &v["pin_encoding"];
    let pin = Pin {
        counter: enc["pin"]["counter"].as_u64().unwrap(),
        digest: unhex(&enc["pin"]["digest"]).try_into().unwrap(),
        key: p256::ecdsa::VerifyingKey::from_sec1_bytes(&unhex(&enc["pin"]["key"])).unwrap(),
    };
    assert_eq!(hex(&pin.encode()), enc["encoded"].as_str().unwrap());
    assert_eq!(Pin::decode(&unhex(&enc["encoded"])), Some(pin));
    for bad in enc["reject"].as_array().unwrap() {
        assert_eq!(Pin::decode(&unhex(&bad["hex"])), None, "{}", bad["name"]);
    }

    // Pin at pairing.
    let accept = &v["pairing"]["accept"];
    let pinned = Pin::from_pairing(
        &unhex(&accept["head_record"]),
        &unhex(&accept["confirmed_digest"]).try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(hex(&pinned.encode()), accept["pin"].as_str().unwrap());
    for bad in v["pairing"]["reject"].as_array().unwrap() {
        let got = Pin::from_pairing(
            &unhex(&bad["head_record"]),
            &unhex(&bad["confirmed_digest"]).try_into().unwrap(),
        )
        .unwrap_err();
        assert_refusal(
            &json!({"refusal": bad["refusal"]}),
            &got,
            bad["name"].as_str().unwrap(),
        );
    }

    // Extension pages.
    let cases = v["extension"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let pin = Pin::decode(&unhex(&case["pin"])).unwrap();
        let pinned = case["pinned_record"]
            .as_str()
            .map(|_| Record::decode(&unhex(&case["pinned_record"])).unwrap());
        let reply = &case["reply"];
        let records: Vec<Record> = reply["records"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|r| Record::decode(&unhex(r)).unwrap())
                    .collect()
            })
            .unwrap_or_default();
        let reply = if reply["kind"] == "invalid" {
            Reply::Invalid
        } else {
            Reply::Page {
                head: Head {
                    counter: reply["head"]["counter"].as_u64().unwrap(),
                    digest: unhex(&reply["head"]["digest"]).try_into().unwrap(),
                },
                records: &records,
            }
        };
        let got = match case["page"].as_str().unwrap() {
            "first" => pin.check_first_page(pinned.as_ref(), reply),
            "next" => pin.check_next_page(reply),
            other => panic!("{name}: unknown page kind {other}"),
        };
        let expect = &case["expect"];
        match got {
            Ok(Checked::Done(p)) => {
                assert_eq!(expect["result"], "done", "{name}");
                assert_eq!(hex(&p.encode()), expect["pin"].as_str().unwrap(), "{name}");
            }
            Ok(Checked::More(p)) => {
                assert_eq!(expect["result"], "more", "{name}");
                assert_eq!(hex(&p.encode()), expect["pin"].as_str().unwrap(), "{name}");
            }
            Err(refusal) => assert_refusal(expect, &refusal, name),
        }
    }
}
