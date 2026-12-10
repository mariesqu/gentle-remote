//! Behaviour of the canonical messages, the approval digest, decisions and the verifier. The
//! expected bytes are assembled by hand here, never by the code under test.
use gentle_remote_phone_request::*;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};

fn lp(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

fn sk() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

fn spki(k: &SigningKey) -> Vec<u8> {
    k.verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

const FP: [u8; 32] = [0xAB; 32];

#[test]
fn the_prompt_message_is_length_prefixed_fields_domain_first() {
    let f = PromptFields {
        host_fingerprint: &FP,
        session_id: "s1",
        epoch: "e1",
        revision: 5,
        text: "hello",
        expires: 1000,
        idem: "i1",
    };
    let text_hash = Sha256::digest(b"hello");
    let want = lp(&[
        b"gentle-remote/v1/session.prompt",
        &FP,
        b"s1",
        b"e1",
        &5u64.to_be_bytes(),
        &text_hash,
        &1000u64.to_be_bytes(),
        b"i1",
    ]);
    assert_eq!(prompt_message(&f), want);
}

#[test]
fn a_changed_prompt_field_changes_the_message() {
    let base = PromptFields {
        host_fingerprint: &FP,
        session_id: "s1",
        epoch: "e1",
        revision: 5,
        text: "hello",
        expires: 1000,
        idem: "i1",
    };
    let m = prompt_message(&base);
    for other in [
        PromptFields {
            text: "hellp",
            ..base
        },
        PromptFields {
            revision: 6,
            ..base
        },
        PromptFields {
            epoch: "e2",
            ..base
        },
        PromptFields {
            session_id: "s2",
            ..base
        },
        PromptFields {
            expires: 1001,
            ..base
        },
        PromptFields { idem: "i2", ..base },
        PromptFields {
            host_fingerprint: &[0; 32],
            ..base
        },
    ] {
        assert_ne!(prompt_message(&other), m);
    }
}

#[test]
fn the_respond_message_is_length_prefixed_fields_domain_first() {
    let nonce = [0x11; 32];
    let digest = [0x22; 32];
    let f = RespondFields {
        host_fingerprint: &FP,
        session_id: "s1",
        epoch: "e1",
        revision: 9,
        request_id: "r1",
        host_nonce: &nonce,
        digest: &digest,
        decision: Decision::Answer(2),
        expires: 2000,
        idem: "i9",
    };
    let want = lp(&[
        b"gentle-remote/v1/permission.respond",
        &FP,
        b"s1",
        b"e1",
        &9u64.to_be_bytes(),
        b"r1",
        &nonce,
        &digest,
        b"answer:2",
        &2000u64.to_be_bytes(),
        b"i9",
    ]);
    assert_eq!(respond_message(&f), want);
}

#[test]
fn the_digest_covers_every_displayed_field_and_each_option() {
    let c = ApprovalContent {
        request_id: "r1",
        kind: ApprovalKind::Tool,
        tool: Some("bash"),
        title: "Run",
        message: "rm -rf x",
        options: &[],
    };
    let want: [u8; 32] = Sha256::digest(lp(&[
        b"gentle-remote/v1/approval-content",
        b"r1",
        b"tool",
        b"bash",
        b"Run",
        b"rm -rf x",
        b"",
    ]))
    .into();
    assert_eq!(approval_digest(&c).unwrap(), want);

    let a = ApprovalContent {
        request_id: "r2",
        kind: ApprovalKind::AskUser,
        tool: None,
        title: "Pick",
        message: "which?",
        options: &["a", "bc"],
    };
    let opts = lp(&[b"a", b"bc"]);
    let want: [u8; 32] = Sha256::digest(lp(&[
        b"gentle-remote/v1/approval-content",
        b"r2",
        b"ask_user",
        b"",
        b"Pick",
        b"which?",
        &opts,
    ]))
    .into();
    assert_eq!(approval_digest(&a).unwrap(), want);

    // Options cannot shift between each other: ["a","bc"] differs from ["ab","c"].
    let shifted = ApprovalContent {
        options: &["ab", "c"],
        ..a
    };
    assert_ne!(approval_digest(&shifted).unwrap(), want);
    // Any single displayed field changes the digest.
    let changed = ApprovalContent {
        message: "which??",
        ..a
    };
    assert_ne!(approval_digest(&changed).unwrap(), want);
}

#[test]
fn malformed_requests_have_no_digest() {
    let tool = ApprovalContent {
        request_id: "r",
        kind: ApprovalKind::Tool,
        tool: Some("bash"),
        title: "t",
        message: "m",
        options: &[],
    };
    for bad in [
        ApprovalContent { tool: None, ..tool },
        ApprovalContent {
            tool: Some(""),
            ..tool
        },
        ApprovalContent {
            options: &["x"],
            ..tool
        },
    ] {
        assert_eq!(approval_digest(&bad), Err(RequestError::BadToolRequest));
    }
    let ask = ApprovalContent {
        kind: ApprovalKind::AskUser,
        tool: None,
        options: &["x"],
        ..tool
    };
    assert!(approval_digest(&ask).is_ok());
    for bad in [
        ApprovalContent {
            tool: Some("bash"),
            ..ask
        },
        ApprovalContent {
            options: &[],
            ..ask
        },
    ] {
        assert_eq!(approval_digest(&bad), Err(RequestError::BadAskUser));
    }
}

#[test]
fn decisions_have_one_canonical_wire_form() {
    assert_eq!(Decision::AllowOnce.as_wire(), "allow_once");
    assert_eq!(Decision::Deny.as_wire(), "deny");
    assert_eq!(Decision::Answer(0).as_wire(), "answer:0");
    assert_eq!(Decision::Answer(12).as_wire(), "answer:12");
    for d in [Decision::AllowOnce, Decision::Deny, Decision::Answer(3)] {
        assert_eq!(Decision::parse(&d.as_wire()), Ok(d));
    }
    for bad in [
        "",
        "allow",
        "ALLOW_ONCE",
        "allow_once ",
        "answer:",
        "answer:-1",
        "answer:+1",
        "answer:01",
        "answer: 1",
        "answer:1.0",
        "answer:4294967296",
        "answer:x",
        "deny\n",
    ] {
        assert_eq!(
            Decision::parse(bad),
            Err(RequestError::BadDecision),
            "{bad:?}"
        );
    }
}

#[test]
fn a_decision_must_fit_the_request() {
    let tool = ApprovalContent {
        request_id: "r",
        kind: ApprovalKind::Tool,
        tool: Some("bash"),
        title: "t",
        message: "m",
        options: &[],
    };
    let ask = ApprovalContent {
        kind: ApprovalKind::AskUser,
        tool: None,
        options: &["a", "b"],
        ..tool
    };
    assert_eq!(Decision::AllowOnce.fits(&tool), Ok(()));
    assert_eq!(Decision::Deny.fits(&tool), Ok(()));
    assert_eq!(
        Decision::Answer(0).fits(&tool),
        Err(RequestError::BadDecision)
    );
    assert_eq!(Decision::Answer(0).fits(&ask), Ok(()));
    assert_eq!(Decision::Answer(1).fits(&ask), Ok(()));
    assert_eq!(
        Decision::Answer(2).fits(&ask),
        Err(RequestError::BadDecision)
    );
    assert_eq!(
        Decision::AllowOnce.fits(&ask),
        Err(RequestError::BadDecision)
    );
    assert_eq!(Decision::Deny.fits(&ask), Err(RequestError::BadDecision));
}

#[test]
fn verify_accepts_a_low_s_der_signature_and_refuses_everything_else() {
    let k = sk();
    let key = spki(&k);
    let msg = b"a message";
    let sig: Signature = k.sign(msg);
    let sig = sig.normalize_s();
    let der = sig.to_der().as_bytes().to_vec();
    assert_eq!(verify(msg, &key, &der), Ok(()));

    // Tampered message.
    assert_eq!(
        verify(b"a messagf", &key, &der),
        Err(VerifyError::BadSignature)
    );
    // Wrong key.
    let other = spki(&SigningKey::from_slice(&[8; 32]).unwrap());
    assert_eq!(verify(msg, &other, &der), Err(VerifyError::BadSignature));
    // High S: the same signature with s replaced by n - s.
    let high = Signature::from_scalars(*sig.r(), -*sig.s()).unwrap();
    assert_ne!(high, sig);
    assert_eq!(
        verify(msg, &key, high.to_der().as_bytes()),
        Err(VerifyError::HighS)
    );
    // Not DER: raw r||s, trailing bytes, empty.
    assert_eq!(
        verify(msg, &key, &sig.to_bytes()),
        Err(VerifyError::BadEncoding)
    );
    let mut trailing = der.clone();
    trailing.push(0);
    assert_eq!(verify(msg, &key, &trailing), Err(VerifyError::BadEncoding));
    assert_eq!(verify(msg, &key, &[]), Err(VerifyError::BadEncoding));
    // Bad keys: truncated, a trailing byte, raw SEC1 point.
    assert_eq!(verify(msg, &key[..90], &der), Err(VerifyError::BadKey));
    let mut long = key.clone();
    long.push(0);
    assert_eq!(verify(msg, &long, &der), Err(VerifyError::BadKey));
    assert_eq!(
        verify(msg, k.verifying_key().to_sec1_bytes().as_ref(), &der),
        Err(VerifyError::BadKey)
    );
}

#[test]
fn a_signature_under_another_domain_does_not_verify() {
    let k = sk();
    let key = spki(&k);
    let f = PromptFields {
        host_fingerprint: &FP,
        session_id: "s1",
        epoch: "e1",
        revision: 5,
        text: "hello",
        expires: 1000,
        idem: "i1",
    };
    let sig: Signature = k.sign(&prompt_message(&f));
    let der = sig.normalize_s().to_der().as_bytes().to_vec();
    assert_eq!(verify(&prompt_message(&f), &key, &der), Ok(()));
    let nonce = [1; 32];
    let digest = [2; 32];
    let r = RespondFields {
        host_fingerprint: &FP,
        session_id: "s1",
        epoch: "e1",
        revision: 5,
        request_id: "r",
        host_nonce: &nonce,
        digest: &digest,
        decision: Decision::Deny,
        expires: 1000,
        idem: "i1",
    };
    assert_eq!(
        verify(&respond_message(&r), &key, &der),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn a_non_minimal_der_signature_or_a_compressed_spki_is_refused() {
    let k = sk();
    let key = spki(&k);
    let msg = b"a message";
    let sig: Signature = k.sign(msg);
    let sig = sig.normalize_s();
    let der = sig.to_der().as_bytes().to_vec();
    assert_eq!(verify(msg, &key, &der), Ok(()));

    // Long-form length: `30 81 LL ...` instead of `30 LL ...`.
    let mut long_form = vec![0x30, 0x81, der[1]];
    long_form.extend_from_slice(&der[2..]);
    assert_eq!(verify(msg, &key, &long_form), Err(VerifyError::BadEncoding));

    // An extra leading zero on r: `02 LL r` becomes `02 LL+1 00 r`, the sequence grows by one.
    let r_len = der[3] as usize;
    let mut padded = vec![0x30, der[1] + 1, 0x02, der[3] + 1, 0x00];
    padded.extend_from_slice(&der[4..4 + r_len]);
    padded.extend_from_slice(&der[4 + r_len..]);
    assert_eq!(verify(msg, &key, &padded), Err(VerifyError::BadEncoding));

    // A well-formed SPKI whose point is compressed.
    let mut compressed = key[..26].to_vec();
    compressed[0] = 0x30;
    compressed[1] = 0x39;
    compressed[25] = 0x00;
    compressed[24] = 0x22;
    compressed.extend_from_slice(k.verifying_key().to_sec1_point(true).as_bytes());
    assert_eq!(compressed.len(), 59);
    assert_eq!(parse_key(&compressed), Err(VerifyError::BadKey));
    assert_eq!(verify(msg, &compressed, &der), Err(VerifyError::BadKey));
}
