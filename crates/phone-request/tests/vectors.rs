//! Shared Rust/TypeScript vectors for signed phone requests (`docs/vectors/phone-requests.json`).
//!
//! `reference()` builds the vectors with its own byte assembly (independent of the crate under
//! test) and a fixed key whose signatures are deterministic (RFC 6979). One test checks the
//! checked-in file against a fresh generation, another runs every case in the file through
//! `gentle-remote-phone-request`. The TypeScript bridge and the phone run the same file.
//!
//! To regenerate after a deliberate change:
//! `cargo test -p gentle-remote-phone-request --test vectors -- --ignored regenerate_vectors`
use gentle_remote_phone_request::{
    ApprovalContent, ApprovalKind, Decision, PromptFields, RespondFields, VerifyError,
    approval_digest, prompt_message, respond_message, verify,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::pkcs8::EncodePublicKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/vectors/phone-requests.json"
);

/// Exact case counts. `reference()` asserts its lists have these lengths and the checker asserts
/// the file does, so adding or dropping a case means changing the number here on purpose.
const VALID_CASES: usize = 5;
const NEGATIVE_SIGNATURES: usize = 17;
const NEGATIVE_DIGESTS: usize = 3;
const NEGATIVE_DECISIONS: usize = 7;

const FP: [u8; 32] = [0xAB; 32];
const NONCE: [u8; 32] = [0x5C; 32];

// 16 to 64 printable ASCII characters, as PROTOCOL.md requires.
const IDEM_PROMPT: &str = "idem-prompt-000001";
const IDEM_PROMPT_UNICODE: &str = "idem-prompt-000002";
const IDEM_TOOL: &str = "idem-resp-tool-0001";
const IDEM_ASK: &str = "idem-resp-ask-00001";
const IDEM_ASK_UNICODE: &str = "idem-resp-ask-00002";

const PROMPT_TEXT: &str = "Run the tests, please.";
const PROMPT_TEXT_UNICODE: &str = "Lancer les tests déjà écrits, merci 🚀";
const EPOCH: &str = "epoch-a";
const SESSION: &str = "sess-1";
const PROMPT_EXPIRES: u64 = 1_800_000_060;
const RESPOND_EXPIRES: u64 = 1_800_000_120;

fn sk(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn spki(k: &SigningKey) -> Vec<u8> {
    k.verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

/// Each field as a 4-byte big-endian length (in bytes of the UTF-8 encoding) then its bytes.
fn lp(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

fn sig_low(k: &SigningKey, msg: &[u8]) -> Signature {
    let s: Signature = k.sign(msg);
    s.normalize_s()
}

fn der_hex(s: &Signature) -> String {
    hex::encode(s.to_der().as_bytes())
}

// --- the hand-assembled reference encodings ---

fn prompt_bytes(session: &str, rev: u64, text: &str, exp: u64, idem: &str) -> Vec<u8> {
    lp(&[
        b"gentle-remote/v1/session.prompt",
        &FP,
        session.as_bytes(),
        EPOCH.as_bytes(),
        &rev.to_be_bytes(),
        &Sha256::digest(text.as_bytes()),
        &exp.to_be_bytes(),
        idem.as_bytes(),
    ])
}

#[derive(Clone)]
struct Content {
    request_id: &'static str,
    kind: &'static str,
    tool: Option<&'static str>,
    title: &'static str,
    message: &'static str,
    options: Vec<&'static str>,
}

impl Content {
    fn digest(&self) -> [u8; 32] {
        let opts: Vec<&[u8]> = self.options.iter().map(|o| o.as_bytes()).collect();
        let opts = lp(&opts);
        Sha256::digest(lp(&[
            b"gentle-remote/v1/approval-content",
            self.request_id.as_bytes(),
            self.kind.as_bytes(),
            self.tool.unwrap_or("").as_bytes(),
            self.title.as_bytes(),
            self.message.as_bytes(),
            &opts,
        ]))
        .into()
    }

    fn json(&self) -> Value {
        json!({
            "request_id": self.request_id,
            "type": self.kind,
            "tool": self.tool,
            "title": self.title,
            "message": self.message,
            "options": self.options,
        })
    }
}

fn respond_bytes(
    rev: u64,
    request_id: &str,
    digest: &[u8; 32],
    decision: &str,
    idem: &str,
) -> Vec<u8> {
    lp(&[
        b"gentle-remote/v1/permission.respond",
        &FP,
        SESSION.as_bytes(),
        EPOCH.as_bytes(),
        &rev.to_be_bytes(),
        request_id.as_bytes(),
        &NONCE,
        digest,
        decision.as_bytes(),
        &RESPOND_EXPIRES.to_be_bytes(),
        idem.as_bytes(),
    ])
}

fn tool_content() -> Content {
    Content {
        request_id: "req-tool-1",
        kind: "tool",
        tool: Some("bash"),
        title: "Run command",
        message: "rm -rf build/",
        options: vec![],
    }
}

fn ask_content() -> Content {
    Content {
        request_id: "req-ask-1",
        kind: "ask_user",
        tool: None,
        title: "Which database?",
        message: "Pick one to migrate.",
        options: vec!["postgres", "sqlite", "none of these"],
    }
}

fn ask_unicode_content() -> Content {
    Content {
        request_id: "req-ask-2",
        kind: "ask_user",
        tool: None,
        title: "Quelle base de données ?",
        message: "Choisis-en une à migrer ✅",
        options: vec!["postgrès", "sqlite 🗄️", "aucune"],
    }
}

fn negative(name: &str, spki: &[u8], msg: &[u8], sig: &str, error: &str) -> Value {
    json!({
        "name": name,
        "spki": hex::encode(spki),
        "message": hex::encode(msg),
        "signature": sig,
        "error": error,
    })
}

/// A DER INTEGER for a 32-byte big-endian scalar; `extra_zero` makes it non-minimal.
fn der_int(scalar: &[u8], extra_zero: bool) -> Vec<u8> {
    let first = scalar.iter().position(|b| *b != 0).unwrap();
    let mut body = scalar[first..].to_vec();
    if body[0] >= 0x80 {
        body.insert(0, 0);
    }
    if extra_zero {
        body.insert(0, 0);
    }
    let mut out = vec![0x02, body.len() as u8];
    out.extend(body);
    out
}

/// A DER SEQUENCE of the two integers; `long_form` writes the length as `81 LL` (non-minimal).
fn der_sig(r: &[u8], s: &[u8], long_form: bool, extra_zero_r: bool) -> Vec<u8> {
    let mut body = der_int(r, extra_zero_r);
    body.extend(der_int(s, false));
    let mut out = vec![0x30];
    if long_form {
        out.push(0x81);
    }
    out.push(body.len() as u8);
    out.extend(body);
    out
}

fn valid_prompt(k: &SigningKey, name: &str, text: &str, idem: &str) -> Value {
    let m = prompt_bytes(SESSION, 42, text, PROMPT_EXPIRES, idem);
    json!({
        "name": name,
        "method": "session.prompt",
        "input": {
            "session_id": SESSION, "epoch": EPOCH, "revision": 42,
            "text": text, "expires": PROMPT_EXPIRES, "idem": idem,
        },
        "message": hex::encode(&m),
        "signature": der_hex(&sig_low(k, &m)),
    })
}

fn valid_respond(
    k: &SigningKey,
    name: &str,
    c: &Content,
    rev: u64,
    decision: &str,
    idem: &str,
) -> Value {
    let d = c.digest();
    let m = respond_bytes(rev, c.request_id, &d, decision, idem);
    json!({
        "name": name,
        "method": "permission.respond",
        "content": c.json(),
        "digest": hex::encode(d),
        "input": {
            "session_id": SESSION, "epoch": EPOCH, "revision": rev,
            "request_id": c.request_id, "decision": decision,
            "expires": RESPOND_EXPIRES, "idem": idem,
        },
        "message": hex::encode(&m),
        "signature": der_hex(&sig_low(k, &m)),
    })
}

fn reference() -> Value {
    let k = sk(7);
    let other = sk(8);
    let key = spki(&k);
    let mut negatives: Vec<Value> = Vec::new();

    let pm = prompt_bytes(SESSION, 42, PROMPT_TEXT, PROMPT_EXPIRES, IDEM_PROMPT);
    let ps = sig_low(&k, &pm);
    let tool = tool_content();
    let td = tool.digest();
    let tm = respond_bytes(43, "req-tool-1", &td, "allow_once", IDEM_TOOL);
    let ts = sig_low(&k, &tm);
    let ask = ask_content();
    let ad = ask.digest();
    let am = respond_bytes(44, "req-ask-1", &ad, "answer:1", IDEM_ASK);
    let asig = sig_low(&k, &am);

    let valid = vec![
        valid_prompt(&k, "session.prompt", PROMPT_TEXT, IDEM_PROMPT),
        valid_respond(
            &k,
            "permission.respond: tool, allow once",
            &tool,
            43,
            "allow_once",
            IDEM_TOOL,
        ),
        valid_respond(
            &k,
            "permission.respond: ask_user, answer 1",
            &ask,
            44,
            "answer:1",
            IDEM_ASK,
        ),
        valid_prompt(
            &k,
            "session.prompt: accents and an emoji (UTF-8 byte lengths)",
            PROMPT_TEXT_UNICODE,
            IDEM_PROMPT_UNICODE,
        ),
        valid_respond(
            &k,
            "permission.respond: ask_user with an accented title and emoji options",
            &ask_unicode_content(),
            45,
            "answer:1",
            IDEM_ASK_UNICODE,
        ),
    ];
    assert_eq!(valid.len(), VALID_CASES);

    // Tampered fields: each message differs in one field from the signed one.
    let tamper = |name: &str, msg: Vec<u8>, sig: &Signature| {
        negative(name, &key, &msg, &der_hex(sig), "BadSignature")
    };
    negatives.push(tamper(
        "prompt: text changed",
        prompt_bytes(
            SESSION,
            42,
            "Run the tests, please!",
            PROMPT_EXPIRES,
            IDEM_PROMPT,
        ),
        &ps,
    ));
    negatives.push(tamper(
        "prompt: revision changed",
        prompt_bytes(SESSION, 41, PROMPT_TEXT, PROMPT_EXPIRES, IDEM_PROMPT),
        &ps,
    ));
    negatives.push(tamper(
        "prompt: expiry extended",
        prompt_bytes(SESSION, 42, PROMPT_TEXT, PROMPT_EXPIRES + 1, IDEM_PROMPT),
        &ps,
    ));
    negatives.push(tamper(
        "prompt: other session",
        prompt_bytes("sess-2", 42, PROMPT_TEXT, PROMPT_EXPIRES, IDEM_PROMPT),
        &ps,
    ));
    negatives.push(tamper(
        "respond: decision flipped to deny",
        respond_bytes(43, "req-tool-1", &td, "deny", IDEM_TOOL),
        &ts,
    ));
    negatives.push(tamper(
        "respond: digest of another request",
        respond_bytes(43, "req-tool-1", &ad, "allow_once", IDEM_TOOL),
        &ts,
    ));
    negatives.push(tamper(
        "respond: other request id",
        respond_bytes(43, "req-tool-2", &td, "allow_once", IDEM_TOOL),
        &ts,
    ));
    negatives.push(tamper(
        "respond: answer index changed",
        respond_bytes(44, "req-ask-1", &ad, "answer:2", IDEM_ASK),
        &asig,
    ));

    // Wrong domain: the prompt fields framed under the respond tag, same signature.
    let wrong_domain = lp(&[
        b"gentle-remote/v1/permission.respond",
        &FP,
        SESSION.as_bytes(),
        EPOCH.as_bytes(),
        &42u64.to_be_bytes(),
        &Sha256::digest(PROMPT_TEXT.as_bytes()),
        &PROMPT_EXPIRES.to_be_bytes(),
        IDEM_PROMPT.as_bytes(),
    ]);
    negatives.push(tamper("wrong domain tag", wrong_domain, &ps));

    // Wrong key.
    negatives.push(negative(
        "wrong key",
        &spki(&other),
        &pm,
        &der_hex(&ps),
        "BadSignature",
    ));
    // High S.
    let high = Signature::from_scalars(*ps.r(), -*ps.s()).unwrap();
    negatives.push(negative("high S", &key, &pm, &der_hex(&high), "HighS"));
    // Encodings.
    negatives.push(negative(
        "raw r||s instead of DER",
        &key,
        &pm,
        &hex::encode(ps.to_bytes()),
        "BadEncoding",
    ));
    negatives.push(negative(
        "DER with a trailing byte",
        &key,
        &pm,
        &format!("{}00", der_hex(&ps)),
        "BadEncoding",
    ));
    // Non-minimal DER that carries the right numbers: refused, only one encoding is accepted.
    let raw = ps.to_bytes();
    let (r, s) = raw.split_at(32);
    assert_eq!(
        hex::encode(der_sig(r, s, false, false)),
        der_hex(&ps),
        "the hand-built DER matches the minimal encoding"
    );
    negatives.push(negative(
        "DER with a long-form sequence length",
        &key,
        &pm,
        &hex::encode(der_sig(r, s, true, false)),
        "BadEncoding",
    ));
    negatives.push(negative(
        "DER with an extra leading zero on r",
        &key,
        &pm,
        &hex::encode(der_sig(r, s, false, true)),
        "BadEncoding",
    ));
    // Bad keys: a raw SEC1 point, and a well-formed SPKI holding a compressed point.
    negatives.push(negative(
        "key is a raw SEC1 point",
        k.verifying_key().to_sec1_bytes().as_ref(),
        &pm,
        &der_hex(&ps),
        "BadKey",
    ));
    let mut compressed =
        hex::decode("3039301306072a8648ce3d020106082a8648ce3d030107032200").unwrap();
    compressed.extend_from_slice(k.verifying_key().to_sec1_point(true).as_bytes());
    negatives.push(negative(
        "key is an SPKI with a compressed point",
        &compressed,
        &pm,
        &der_hex(&ps),
        "BadKey",
    ));
    assert_eq!(negatives.len(), NEGATIVE_SIGNATURES);

    // A digest the phone must refuse: the displayed content no longer hashes to it.
    let mut shown = tool_content();
    shown.message = "rm -rf /";
    let digest_negatives = vec![
        json!({
            "name": "tool: message changed after the digest was computed",
            "content": shown.json(),
            "digest": hex::encode(td),
        }),
        json!({
            "name": "ask_user: options reordered",
            "content": Content { options: vec!["sqlite", "postgres", "none of these"], ..ask_content() }.json(),
            "digest": hex::encode(ad),
        }),
        json!({
            "name": "ask_user: option boundary shifted",
            "content": Content { options: vec!["postgressqlite", "", "none of these"], ..ask_content() }.json(),
            "digest": hex::encode(ad),
        }),
    ];
    assert_eq!(digest_negatives.len(), NEGATIVE_DIGESTS);

    // Decisions the host and the phone must refuse, with the request they are checked against.
    // `BadDecision` is raised either by parsing the string or by checking it against the request.
    let bad_decision = |name: &str, decision: &str, c: &Content| {
        json!({
            "name": name,
            "decision": decision,
            "content": c.json(),
            "error": "BadDecision",
        })
    };
    let decision_negatives = vec![
        bad_decision("leading zero", "answer:01", &ask),
        bad_decision("explicit plus sign", "answer:+1", &ask),
        bad_decision("explicit minus sign", "answer:-1", &ask),
        bad_decision("overflows u32", "answer:4294967296", &ask),
        bad_decision("index out of range (three options)", "answer:3", &ask),
        bad_decision("allow_once on an ask_user request", "allow_once", &ask),
        bad_decision("answer:0 on a tool request", "answer:0", &tool),
    ];
    assert_eq!(decision_negatives.len(), NEGATIVE_DECISIONS);

    json!({
        "version": 1,
        "description": "Signed phone requests. Messages and digests are fields of a 4-byte big-endian length (the UTF-8 byte length of text) then bytes, domain tag first; integers are 8 bytes big-endian. Signatures are ECDSA P-256 over SHA-256, strict minimal DER, low-S, made with the fixed key (RFC 6979). Regenerate with the ignored test in crates/phone-request/tests/vectors.rs.",
        "host_fingerprint": hex::encode(FP),
        "host_nonce": hex::encode(NONCE),
        "key": { "private": hex::encode([7u8; 32]), "spki": hex::encode(&key) },
        "valid": valid,
        "negative_signatures": negatives,
        "negative_digests": digest_negatives,
        "negative_decisions": decision_negatives,
    })
}

fn read_vectors() -> Value {
    let text = std::fs::read_to_string(PATH).expect("docs/vectors/phone-requests.json exists");
    serde_json::from_str(&text).unwrap()
}

#[test]
fn the_checked_in_vectors_match_a_fresh_generation() {
    assert!(
        read_vectors() == reference(),
        "docs/vectors/phone-requests.json is stale: run `cargo test -p gentle-remote-phone-request \
         --test vectors -- --ignored regenerate_vectors` and review the diff"
    );
}

#[test]
#[ignore = "writes docs/vectors/phone-requests.json"]
fn regenerate_vectors() {
    let mut text = serde_json::to_string_pretty(&reference()).unwrap();
    text.push('\n');
    std::fs::write(PATH, text).unwrap();
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("a hex string")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

/// Runs `f` on the request content described by a vector's JSON.
fn with_content<T>(v: &Value, f: impl FnOnce(&ApprovalContent<'_>) -> T) -> T {
    let options: Vec<&str> = v["options"].as_array().unwrap().iter().map(s).collect();
    let kind = match s(&v["type"]) {
        "tool" => ApprovalKind::Tool,
        "ask_user" => ApprovalKind::AskUser,
        other => panic!("unknown approval type {other:?}"),
    };
    f(&ApprovalContent {
        request_id: s(&v["request_id"]),
        kind,
        tool: v["tool"].as_str(),
        title: s(&v["title"]),
        message: s(&v["message"]),
        options: &options,
    })
}

fn content_digest(v: &Value) -> [u8; 32] {
    with_content(v, |c| approval_digest(c).unwrap())
}

fn error_name(e: &VerifyError) -> &'static str {
    match e {
        VerifyError::BadKey => "BadKey",
        VerifyError::BadEncoding => "BadEncoding",
        VerifyError::HighS => "HighS",
        VerifyError::BadSignature => "BadSignature",
    }
}

#[test]
fn every_vector_case_holds_through_phone_request() {
    let v = read_vectors();
    let fp: [u8; 32] = unhex(&v["host_fingerprint"]).try_into().unwrap();
    let nonce: [u8; 32] = unhex(&v["host_nonce"]).try_into().unwrap();
    let key = unhex(&v["key"]["spki"]);

    let valid = v["valid"].as_array().unwrap();
    assert_eq!(valid.len(), VALID_CASES);
    for case in valid {
        let name = s(&case["name"]);
        let i = &case["input"];
        let idem = s(&i["idem"]);
        assert!(
            (16..=64).contains(&idem.len()) && idem.bytes().all(|b| (0x20..0x7f).contains(&b)),
            "{name}: idem is 16 to 64 printable ASCII characters"
        );
        let message = match s(&case["method"]) {
            "session.prompt" => prompt_message(&PromptFields {
                host_fingerprint: &fp,
                session_id: s(&i["session_id"]),
                epoch: s(&i["epoch"]),
                revision: i["revision"].as_u64().unwrap(),
                text: s(&i["text"]),
                expires: i["expires"].as_u64().unwrap(),
                idem,
            }),
            "permission.respond" => {
                let digest: [u8; 32] = unhex(&case["digest"]).try_into().unwrap();
                assert_eq!(content_digest(&case["content"]), digest, "{name}: digest");
                let decision = Decision::parse(s(&i["decision"])).unwrap();
                with_content(&case["content"], |c| decision.fits(c)).unwrap();
                respond_message(&RespondFields {
                    host_fingerprint: &fp,
                    session_id: s(&i["session_id"]),
                    epoch: s(&i["epoch"]),
                    revision: i["revision"].as_u64().unwrap(),
                    request_id: s(&i["request_id"]),
                    host_nonce: &nonce,
                    digest: &digest,
                    decision,
                    expires: i["expires"].as_u64().unwrap(),
                    idem,
                })
            }
            other => panic!("unknown method {other:?}"),
        };
        assert_eq!(message, unhex(&case["message"]), "{name}: message");
        assert_eq!(
            verify(&message, &key, &unhex(&case["signature"])),
            Ok(()),
            "{name}: signature"
        );
    }

    let negatives = v["negative_signatures"].as_array().unwrap();
    assert_eq!(negatives.len(), NEGATIVE_SIGNATURES);
    for n in negatives {
        let got = verify(
            &unhex(&n["message"]),
            &unhex(&n["spki"]),
            &unhex(&n["signature"]),
        );
        assert_eq!(
            got.as_ref().map_err(error_name),
            Err(s(&n["error"])),
            "{}",
            s(&n["name"])
        );
    }

    let digests = v["negative_digests"].as_array().unwrap();
    assert_eq!(digests.len(), NEGATIVE_DIGESTS);
    for n in digests {
        let digest: [u8; 32] = unhex(&n["digest"]).try_into().unwrap();
        assert_ne!(content_digest(&n["content"]), digest, "{}", s(&n["name"]));
    }

    let decisions = v["negative_decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), NEGATIVE_DECISIONS);
    for n in decisions {
        let got = Decision::parse(s(&n["decision"]))
            .and_then(|d| with_content(&n["content"], |c| d.fits(c)));
        assert_eq!(
            got.map_err(|_| "BadDecision"),
            Err(s(&n["error"])),
            "{}",
            s(&n["name"])
        );
    }
}
