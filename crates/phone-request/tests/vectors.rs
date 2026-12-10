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

const FP: [u8; 32] = [0xAB; 32];
const NONCE: [u8; 32] = [0x5C; 32];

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

fn prompt_bytes(session: &str, epoch: &str, rev: u64, text: &str, exp: u64, idem: &str) -> Vec<u8> {
    lp(&[
        b"gentle-remote/v1/session.prompt",
        &FP,
        session.as_bytes(),
        epoch.as_bytes(),
        &rev.to_be_bytes(),
        &Sha256::digest(text.as_bytes()),
        &exp.to_be_bytes(),
        idem.as_bytes(),
    ])
}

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

#[allow(clippy::too_many_arguments)]
fn respond_bytes(
    session: &str,
    epoch: &str,
    rev: u64,
    request_id: &str,
    digest: &[u8; 32],
    decision: &str,
    exp: u64,
    idem: &str,
) -> Vec<u8> {
    lp(&[
        b"gentle-remote/v1/permission.respond",
        &FP,
        session.as_bytes(),
        epoch.as_bytes(),
        &rev.to_be_bytes(),
        request_id.as_bytes(),
        &NONCE,
        digest,
        decision.as_bytes(),
        &exp.to_be_bytes(),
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

fn negative(name: &str, spki: &[u8], msg: &[u8], sig: &str, error: &str) -> Value {
    json!({
        "name": name,
        "spki": hex::encode(spki),
        "message": hex::encode(msg),
        "signature": sig,
        "error": error,
    })
}

fn reference() -> Value {
    let k = sk(7);
    let other = sk(8);
    let key = spki(&k);
    let mut negatives: Vec<Value> = Vec::new();

    // session.prompt
    let prompt_in = json!({
        "session_id": "sess-1", "epoch": "epoch-a", "revision": 42,
        "text": "Run the tests, please.", "expires": 1_800_000_060u64, "idem": "idem-prompt-1",
    });
    let pm = prompt_bytes(
        "sess-1",
        "epoch-a",
        42,
        "Run the tests, please.",
        1_800_000_060,
        "idem-prompt-1",
    );
    let ps = sig_low(&k, &pm);

    // tool approval
    let tool = tool_content();
    let td = tool.digest();
    let tm = respond_bytes(
        "sess-1",
        "epoch-a",
        43,
        "req-tool-1",
        &td,
        "allow_once",
        1_800_000_120,
        "idem-resp-1",
    );
    let ts = sig_low(&k, &tm);

    // ask_user approval
    let ask = ask_content();
    let ad = ask.digest();
    let am = respond_bytes(
        "sess-1",
        "epoch-a",
        44,
        "req-ask-1",
        &ad,
        "answer:1",
        1_800_000_120,
        "idem-resp-2",
    );
    let asig = sig_low(&k, &am);

    // Tampered fields: each message differs in one field from the signed one.
    let tamper = |name: &str, msg: Vec<u8>, sig: &Signature| {
        negative(name, &key, &msg, &der_hex(sig), "BadSignature")
    };
    negatives.push(tamper(
        "prompt: text changed",
        prompt_bytes(
            "sess-1",
            "epoch-a",
            42,
            "Run the tests, please!",
            1_800_000_060,
            "idem-prompt-1",
        ),
        &ps,
    ));
    negatives.push(tamper(
        "prompt: revision changed",
        prompt_bytes(
            "sess-1",
            "epoch-a",
            41,
            "Run the tests, please.",
            1_800_000_060,
            "idem-prompt-1",
        ),
        &ps,
    ));
    negatives.push(tamper(
        "prompt: expiry extended",
        prompt_bytes(
            "sess-1",
            "epoch-a",
            42,
            "Run the tests, please.",
            1_800_000_061,
            "idem-prompt-1",
        ),
        &ps,
    ));
    negatives.push(tamper(
        "prompt: other session",
        prompt_bytes(
            "sess-2",
            "epoch-a",
            42,
            "Run the tests, please.",
            1_800_000_060,
            "idem-prompt-1",
        ),
        &ps,
    ));
    negatives.push(tamper(
        "respond: decision flipped to deny",
        respond_bytes(
            "sess-1",
            "epoch-a",
            43,
            "req-tool-1",
            &td,
            "deny",
            1_800_000_120,
            "idem-resp-1",
        ),
        &ts,
    ));
    negatives.push(tamper(
        "respond: digest of another request",
        respond_bytes(
            "sess-1",
            "epoch-a",
            43,
            "req-tool-1",
            &ad,
            "allow_once",
            1_800_000_120,
            "idem-resp-1",
        ),
        &ts,
    ));
    negatives.push(tamper(
        "respond: other request id",
        respond_bytes(
            "sess-1",
            "epoch-a",
            43,
            "req-tool-2",
            &td,
            "allow_once",
            1_800_000_120,
            "idem-resp-1",
        ),
        &ts,
    ));
    negatives.push(tamper(
        "respond: answer index changed",
        respond_bytes(
            "sess-1",
            "epoch-a",
            44,
            "req-ask-1",
            &ad,
            "answer:2",
            1_800_000_120,
            "idem-resp-2",
        ),
        &asig,
    ));

    // Wrong domain: the prompt fields framed under the respond tag, same signature.
    let wrong_domain = lp(&[
        b"gentle-remote/v1/permission.respond",
        &FP,
        b"sess-1",
        b"epoch-a",
        &42u64.to_be_bytes(),
        &Sha256::digest(b"Run the tests, please."),
        &1_800_000_060u64.to_be_bytes(),
        b"idem-prompt-1",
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
    // Bad key: a raw SEC1 point instead of SPKI.
    negatives.push(negative(
        "key is a raw SEC1 point",
        k.verifying_key().to_sec1_bytes().as_ref(),
        &pm,
        &der_hex(&ps),
        "BadKey",
    ));

    // A digest the phone must refuse: the displayed content no longer hashes to it.
    let mut shown = tool_content();
    shown.message = "rm -rf /";
    let digest_negatives = json!([
        {
            "name": "tool: message changed after the digest was computed",
            "content": shown.json(),
            "digest": hex::encode(td),
        },
        {
            "name": "ask_user: options reordered",
            "content": Content { options: vec!["sqlite", "postgres", "none of these"], ..ask_content() }.json(),
            "digest": hex::encode(ad),
        },
        {
            "name": "ask_user: option boundary shifted",
            "content": Content { options: vec!["postgressqlite", "", "none of these"], ..ask_content() }.json(),
            "digest": hex::encode(ad),
        },
    ]);

    json!({
        "version": 1,
        "description": "Signed phone requests. Messages and digests are fields of a 4-byte big-endian length then bytes, domain tag first; integers are 8 bytes big-endian. Signatures are ECDSA P-256 over SHA-256, strict DER, low-S, made with the fixed key (RFC 6979). Regenerate with the ignored test in crates/phone-request/tests/vectors.rs.",
        "host_fingerprint": hex::encode(FP),
        "host_nonce": hex::encode(NONCE),
        "key": { "private": hex::encode([7u8; 32]), "spki": hex::encode(&key) },
        "valid": [
            {
                "name": "session.prompt",
                "method": "session.prompt",
                "input": prompt_in,
                "message": hex::encode(&pm),
                "signature": der_hex(&ps),
            },
            {
                "name": "permission.respond: tool, allow once",
                "method": "permission.respond",
                "content": tool.json(),
                "digest": hex::encode(td),
                "input": {
                    "session_id": "sess-1", "epoch": "epoch-a", "revision": 43,
                    "request_id": "req-tool-1", "decision": "allow_once",
                    "expires": 1_800_000_120u64, "idem": "idem-resp-1",
                },
                "message": hex::encode(&tm),
                "signature": der_hex(&ts),
            },
            {
                "name": "permission.respond: ask_user, answer 1",
                "method": "permission.respond",
                "content": ask.json(),
                "digest": hex::encode(ad),
                "input": {
                    "session_id": "sess-1", "epoch": "epoch-a", "revision": 44,
                    "request_id": "req-ask-1", "decision": "answer:1",
                    "expires": 1_800_000_120u64, "idem": "idem-resp-2",
                },
                "message": hex::encode(&am),
                "signature": der_hex(&asig),
            },
        ],
        "negative_signatures": negatives,
        "negative_digests": digest_negatives,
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

fn content_digest(v: &Value) -> [u8; 32] {
    let options: Vec<&str> = v["options"].as_array().unwrap().iter().map(s).collect();
    let c = ApprovalContent {
        request_id: s(&v["request_id"]),
        kind: match s(&v["type"]) {
            "tool" => ApprovalKind::Tool,
            _ => ApprovalKind::AskUser,
        },
        tool: v["tool"].as_str(),
        title: s(&v["title"]),
        message: s(&v["message"]),
        options: &options,
    };
    approval_digest(&c).unwrap()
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
    assert_eq!(valid.len(), 3);
    for case in valid {
        let name = s(&case["name"]);
        let i = &case["input"];
        let message = if s(&case["method"]) == "session.prompt" {
            prompt_message(&PromptFields {
                host_fingerprint: &fp,
                session_id: s(&i["session_id"]),
                epoch: s(&i["epoch"]),
                revision: i["revision"].as_u64().unwrap(),
                text: s(&i["text"]),
                expires: i["expires"].as_u64().unwrap(),
                idem: s(&i["idem"]),
            })
        } else {
            let digest: [u8; 32] = unhex(&case["digest"]).try_into().unwrap();
            assert_eq!(content_digest(&case["content"]), digest, "{name}: digest");
            let decision = Decision::parse(s(&i["decision"])).unwrap();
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
                idem: s(&i["idem"]),
            })
        };
        assert_eq!(message, unhex(&case["message"]), "{name}: message");
        assert_eq!(
            verify(&message, &key, &unhex(&case["signature"])),
            Ok(()),
            "{name}: signature"
        );
    }

    let negatives = v["negative_signatures"].as_array().unwrap();
    assert!(negatives.len() >= 14);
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

    for n in v["negative_digests"].as_array().unwrap() {
        let digest: [u8; 32] = unhex(&n["digest"]).try_into().unwrap();
        assert_ne!(content_digest(&n["content"]), digest, "{}", s(&n["name"]));
    }
}
