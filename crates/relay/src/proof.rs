//! Relay host proof (challenge/response), ported from the pinned `@orca-cloud/relay-contract`
//! `host-proof-transcript.ts` and the desktop host check `relay-host-proof.ts`.
//!
//! The relay seals `(transcript, secret)` to the host's static box key with an ephemeral key; the
//! host opens it, rebuilds the transcript from *its own* expectation (notably the `relayOrigin` it
//! dialled, compared by exact bytes) and answers `HMAC-SHA256(secret, mac_input(transcript))`.
//! Primitives come from audited crates only: `crypto_box` (XSalsa20-Poly1305 `SalsaBox`, the same
//! construction as tweetnacl `box`), `hmac` and `sha2`.

use base64::{Engine, engine::general_purpose::STANDARD};
use crypto_secretbox::{Nonce, XSalsa20Poly1305, aead::Aead};
use gentle_remote_e2ee::{HostKeys, Zeroizing};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

pub const TRANSCRIPT_DOMAIN: &str = "orca-relay-host-proof/v1";
pub const CHALLENGE_DOMAIN: &str = "orca-relay-host-challenge/v1";
const SKEW_MS: u64 = 30_000;
const MAX_WINDOW_MS: u64 = 10_000;
const TRANSCRIPT_FIELDS: usize = 16;

/// Everything the transcript binds.
pub struct TranscriptInput<'a> {
    pub relay_origin: &'a str,
    pub relay_ephemeral_public_key: [u8; 32],
    pub challenge_nonce: [u8; 24],
    pub challenge_id: &'a str,
    pub issued_at: u64,
    pub expires_at: u64,
    pub user_id: &'a str,
    pub profile_id: &'a str,
    pub organization_id: &'a str,
    pub relay_host_id: &'a str,
    pub host_public_key: [u8; 32],
    pub assignment_epoch: u64,
    pub previous_generation: Option<u64>,
    pub resume_requested: bool,
}

fn field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(&(name.len() as u32).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

pub fn build_transcript(i: &TranscriptInput) -> Vec<u8> {
    let mut o = Vec::new();
    field(&mut o, "protocol", TRANSCRIPT_DOMAIN.as_bytes());
    field(&mut o, "version", &[1]);
    field(&mut o, "relayOrigin", i.relay_origin.as_bytes());
    field(
        &mut o,
        "relayEphemeralPublicKey",
        &i.relay_ephemeral_public_key,
    );
    field(&mut o, "challengeNonce", &i.challenge_nonce);
    field(&mut o, "challengeId", i.challenge_id.as_bytes());
    field(&mut o, "issuedAt", &i.issued_at.to_be_bytes());
    field(&mut o, "expiresAt", &i.expires_at.to_be_bytes());
    field(&mut o, "userId", i.user_id.as_bytes());
    field(&mut o, "profileId", i.profile_id.as_bytes());
    field(&mut o, "organizationId", i.organization_id.as_bytes());
    field(&mut o, "relayHostId", i.relay_host_id.as_bytes());
    field(&mut o, "hostPublicKey", &i.host_public_key);
    field(&mut o, "assignmentEpoch", &i.assignment_epoch.to_be_bytes());
    match i.previous_generation {
        Some(g) => field(&mut o, "previousGeneration", &g.to_be_bytes()),
        None => field(&mut o, "previousGeneration", &[]),
    }
    field(&mut o, "resumeRequested", &[i.resume_requested as u8]);
    o
}

pub fn build_challenge_plaintext(transcript: &[u8], secret: &[u8; 32]) -> Vec<u8> {
    let mut o = format!("{CHALLENGE_DOMAIN}\0").into_bytes();
    o.extend_from_slice(&(transcript.len() as u32).to_be_bytes());
    o.extend_from_slice(transcript);
    o.extend_from_slice(secret);
    o
}

pub fn build_mac_input(transcript: &[u8]) -> Vec<u8> {
    let mut o = format!("{TRANSCRIPT_DOMAIN}\0ack\0").into_bytes();
    o.extend_from_slice(transcript);
    o
}

pub fn proof(secret: &[u8; 32], transcript: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(&build_mac_input(transcript));
    mac.finalize().into_bytes().into()
}

/// Strict parse: name/value pairs, no trailing bytes, no duplicate names.
fn parse_fields(t: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut o = 0usize;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let rd = |o: &mut usize| -> Option<&[u8]> {
        let len = u32::from_be_bytes(t.get(*o..o.checked_add(4)?)?.try_into().ok()?) as usize;
        *o += 4;
        let s = t.get(*o..o.checked_add(len)?)?;
        *o += len;
        Some(s)
    };
    while o < t.len() {
        let name = String::from_utf8(rd(&mut o)?.to_vec()).ok()?;
        let val = rd(&mut o)?.to_vec();
        if out.iter().any(|(n, _)| *n == name) {
            return None;
        }
        out.push((name, val));
    }
    Some(out)
}

/// The relay's `host-challenge` frame.
pub struct Challenge {
    pub challenge_id: String,
    pub relay_ephemeral_public_key_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub expires_at: u64,
}

/// What this host expects the transcript to say.
pub struct Context<'a> {
    /// The origin this host dialled: the `cellUrl` from `/v1/assign`, never normalized.
    pub relay_origin: &'a str,
    pub user_id: &'a str,
    pub profile_id: &'a str,
    pub organization_id: &'a str,
    pub relay_host_id: &'a str,
    pub host_public_key: [u8; 32],
    pub host_keys: &'a (dyn HostKeys + Send + Sync),
    pub assignment_epoch: u64,
    pub previous_generation: Option<u64>,
    pub resume_requested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    #[error("challenge is not well-formed: {0}")]
    Malformed(&'static str),
    #[error("challenge box did not open")]
    BoxOpen,
    #[error("challenge window invalid: {0}")]
    Window(&'static str),
    /// The relay's transcript differs from what this host expects in these fields.
    #[error("transcript mismatch in: {}", .0.join(", "))]
    Transcript(Vec<String>),
    #[error("clock skew too large (offset {offset_ms} ms)")]
    ClockSkew { offset_ms: i64 },
}

impl ProofError {
    /// True when the *only* disagreement is the resume bookkeeping, which is how a relay that
    /// has no session to rebind (for example after a restart) answers a rebind request.
    pub fn is_resume_mismatch(&self) -> bool {
        matches!(self, Self::Transcript(f) if !f.is_empty()
            && f.iter().all(|n| n == "resumeRequested" || n == "previousGeneration"))
    }
}

/// `now - issued` in milliseconds, saturating at the `i64` range (the inputs are untrusted).
pub(crate) fn skew_offset_ms(now_ms: u64, issued: u64) -> i64 {
    let d = i128::from(now_ms) - i128::from(issued);
    d.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Opens and validates a challenge and returns the base64 proof, or the reason the host must
/// reject it (and close the socket).
pub fn answer_challenge(ch: &Challenge, cx: &Context, now_ms: u64) -> Result<String, ProofError> {
    use ProofError::{BoxOpen, Malformed, Window};
    let relay_key: [u8; 32] = STANDARD
        .decode(&ch.relay_ephemeral_public_key_b64)
        .map_err(|_| Malformed("relay key encoding"))?
        .try_into()
        .map_err(|_| Malformed("relay key length"))?;
    let nonce: [u8; 24] = STANDARD
        .decode(&ch.nonce_b64)
        .map_err(|_| Malformed("nonce encoding"))?
        .try_into()
        .map_err(|_| Malformed("nonce length"))?;
    let ct = STANDARD
        .decode(&ch.ciphertext_b64)
        .map_err(|_| Malformed("ciphertext encoding"))?;
    let shared = cx.host_keys.shared_key(&relay_key).map_err(|_| BoxOpen)?;
    let sb = <XSalsa20Poly1305 as crypto_secretbox::KeyInit>::new(shared.as_bytes().into());
    let plain = Zeroizing::new(
        sb.decrypt(Nonce::from_slice(&nonce), ct.as_slice())
            .map_err(|_| BoxOpen)?,
    );

    let dom = format!("{CHALLENGE_DOMAIN}\0");
    let rest = plain
        .strip_prefix(dom.as_bytes())
        .ok_or(Malformed("plaintext domain"))?;
    let tlen = u32::from_be_bytes(
        rest.get(0..4)
            .ok_or(Malformed("plaintext length"))?
            .try_into()
            .expect("4 bytes"),
    ) as usize;
    let body = &rest[4..];
    if tlen.checked_add(32) != Some(body.len()) {
        return Err(Malformed("plaintext layout"));
    }
    let (transcript, secret) = body.split_at(tlen);
    let secret: &[u8; 32] = secret.try_into().expect("32 bytes");

    let fields = parse_fields(transcript).ok_or(Malformed("transcript structure"))?;
    if fields.len() != TRANSCRIPT_FIELDS {
        return Err(Malformed("transcript structure"));
    }
    let get = |n: &str| {
        fields
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_slice())
    };
    let u64f = |n: &str| {
        get(n)
            .and_then(|v| <[u8; 8]>::try_from(v).ok())
            .map(u64::from_be_bytes)
    };
    let issued = u64f("issuedAt").ok_or(Malformed("issuedAt unreadable"))?;
    let expires = u64f("expiresAt").ok_or(Malformed("expiresAt unreadable"))?;
    if issued > ch.expires_at {
        return Err(Window("issued after expiry"));
    }
    if ch.expires_at - issued > MAX_WINDOW_MS {
        return Err(Window("window longer than 10 s"));
    }
    if expires != ch.expires_at {
        return Err(Window("expiry inconsistent"));
    }
    let expected = build_transcript(&TranscriptInput {
        relay_origin: cx.relay_origin,
        relay_ephemeral_public_key: relay_key,
        challenge_nonce: nonce,
        challenge_id: &ch.challenge_id,
        issued_at: issued,
        expires_at: ch.expires_at,
        user_id: cx.user_id,
        profile_id: cx.profile_id,
        organization_id: cx.organization_id,
        relay_host_id: cx.relay_host_id,
        host_public_key: cx.host_public_key,
        assignment_epoch: cx.assignment_epoch,
        previous_generation: cx.previous_generation,
        resume_requested: cx.resume_requested,
    });
    if expected != transcript {
        let bad = parse_fields(&expected)
            .expect("own transcript parses")
            .into_iter()
            .filter(|(k, v)| get(k) != Some(v.as_slice()))
            .map(|(k, _)| k)
            .collect();
        return Err(ProofError::Transcript(bad));
    }
    if !(issued.saturating_sub(SKEW_MS) <= now_ms
        && now_ms.saturating_sub(SKEW_MS) <= ch.expires_at)
    {
        return Err(ProofError::ClockSkew {
            offset_ms: skew_offset_ms(now_ms, issued),
        });
    }
    Ok(STANDARD.encode(proof(secret, transcript)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_box::{PublicKey, SalsaBox, SecretKey};
    use gentle_remote_e2ee::StaticHostKey;
    use serde_json::Value;

    fn vectors() -> Value {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../spikes/03-e2ee-vectors/vectors/relay-host-proof.json"
        );
        serde_json::from_str(&std::fs::read_to_string(p).expect("vector file")).unwrap()
    }
    fn hx<const N: usize>(v: &Value) -> [u8; N] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    struct Case {
        v: Value,
        host_keys: StaticHostKey,
        ch: Challenge,
    }
    impl Case {
        fn cx(&self) -> Context<'_> {
            let i = &self.v["inputs"];
            Context {
                relay_origin: i["relayOrigin"].as_str().unwrap(),
                user_id: i["userId"].as_str().unwrap(),
                profile_id: i["profileId"].as_str().unwrap(),
                organization_id: i["organizationId"].as_str().unwrap(),
                relay_host_id: i["relayHostId"].as_str().unwrap(),
                host_public_key: hx(&i["hostPublicKeyHex"]),
                host_keys: &self.host_keys,
                assignment_epoch: i["assignmentEpoch"].as_u64().unwrap(),
                previous_generation: i["previousGeneration"].as_u64(),
                resume_requested: i["resumeRequested"].as_bool().unwrap(),
            }
        }
        fn now(&self) -> u64 {
            self.v["inputs"]["hostNowForSkewCheck"].as_u64().unwrap()
        }
    }

    fn cases() -> Vec<Case> {
        vectors()["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let m = &c["hostChallengeMessage"];
                Case {
                    host_keys: StaticHostKey::from_secret(Zeroizing::new(hx(
                        &c["inputs"]["hostSecretKeyHex"],
                    ))),
                    ch: Challenge {
                        challenge_id: m["challengeId"].as_str().unwrap().into(),
                        relay_ephemeral_public_key_b64: m["relayEphemeralPublicKeyB64"]
                            .as_str()
                            .unwrap()
                            .into(),
                        nonce_b64: m["nonceB64"].as_str().unwrap().into(),
                        ciphertext_b64: m["ciphertextB64"].as_str().unwrap().into(),
                        expires_at: m["expiresAt"].as_u64().unwrap(),
                    },
                    v: c.clone(),
                }
            })
            .collect()
    }

    #[test]
    fn transcript_plaintext_box_mac_and_proof_match_vectors_byte_for_byte() {
        let cs = cases();
        assert!(cs.len() >= 2);
        for c in &cs {
            let i = &c.v["inputs"];
            let cx = c.cx();
            let t = build_transcript(&TranscriptInput {
                relay_origin: cx.relay_origin,
                relay_ephemeral_public_key: hx(&i["relayEphemeralPublicKeyHex"]),
                challenge_nonce: hx(&i["challengeNonceHex"]),
                challenge_id: &c.ch.challenge_id,
                issued_at: i["issuedAt"].as_u64().unwrap(),
                expires_at: i["expiresAt"].as_u64().unwrap(),
                user_id: cx.user_id,
                profile_id: cx.profile_id,
                organization_id: cx.organization_id,
                relay_host_id: cx.relay_host_id,
                host_public_key: cx.host_public_key,
                assignment_epoch: cx.assignment_epoch,
                previous_generation: cx.previous_generation,
                resume_requested: cx.resume_requested,
            });
            let desc = c.v["description"].as_str().unwrap();
            assert_eq!(
                hex::encode(&t),
                c.v["transcriptHex"].as_str().unwrap(),
                "{desc}"
            );
            let secret: [u8; 32] = hx(&i["challengeSecretHex"]);
            let plain = build_challenge_plaintext(&t, &secret);
            assert_eq!(
                hex::encode(&plain),
                c.v["challengePlaintextHex"].as_str().unwrap(),
                "{desc}"
            );
            let relay_sk = SecretKey::from(hx::<32>(&i["relayEphemeralSecretKeyHex"]));
            let sb = SalsaBox::new(&PublicKey::from(cx.host_public_key), &relay_sk);
            let nonce: [u8; 24] = hx(&i["challengeNonceHex"]);
            let ct = sb
                .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
                .unwrap();
            assert_eq!(
                hex::encode(&ct),
                c.v["challengeBox"]["ciphertextHex"].as_str().unwrap(),
                "{desc}"
            );
            assert_eq!(
                hex::encode(build_mac_input(&t)),
                c.v["macInputHex"].as_str().unwrap(),
                "{desc}"
            );
            assert_eq!(
                hex::encode(proof(&secret, &t)),
                c.v["proofHex"].as_str().unwrap(),
                "{desc}"
            );
            assert_eq!(
                answer_challenge(&c.ch, &cx, c.now()).unwrap(),
                c.v["proofB64"].as_str().unwrap(),
                "{desc}"
            );
        }
    }

    #[test]
    fn host_rejects_wrong_origin_epoch_resume_flag_corruption_skew_and_window() {
        let c = &cases()[0];
        let names = |e: ProofError| match e {
            ProofError::Transcript(f) => f,
            other => panic!("expected transcript mismatch, got {other:?}"),
        };
        // Exact bytes: a trailing slash or a different host is a different origin.
        for origin in [
            "https://relay.example.test/",
            "https://Relay.example.test",
            "http://relay.example.test",
        ] {
            let cx = Context {
                relay_origin: origin,
                ..c.cx()
            };
            assert_eq!(
                names(answer_challenge(&c.ch, &cx, c.now()).unwrap_err()),
                ["relayOrigin"]
            );
        }
        let cx = Context {
            assignment_epoch: 8,
            ..c.cx()
        };
        assert_eq!(
            names(answer_challenge(&c.ch, &cx, c.now()).unwrap_err()),
            ["assignmentEpoch"]
        );
        let cx = Context {
            resume_requested: false,
            ..c.cx()
        };
        let e = answer_challenge(&c.ch, &cx, c.now()).unwrap_err();
        assert!(e.is_resume_mismatch());
        assert_eq!(names(e), ["resumeRequested"]);
        let cx = Context {
            previous_generation: None,
            ..c.cx()
        };
        let e = answer_challenge(&c.ch, &cx, c.now()).unwrap_err();
        assert!(e.is_resume_mismatch());
        let cx = Context {
            relay_origin: "https://other",
            ..c.cx()
        };
        assert!(
            !answer_challenge(&c.ch, &cx, c.now())
                .unwrap_err()
                .is_resume_mismatch()
        );

        let mut bad = Challenge {
            ciphertext_b64: c.ch.ciphertext_b64.clone(),
            ..clone_ch(&c.ch)
        };
        bad.ciphertext_b64.replace_range(
            10..11,
            if &bad.ciphertext_b64[10..11] == "A" {
                "B"
            } else {
                "A"
            },
        );
        assert_eq!(
            answer_challenge(&bad, &c.cx(), c.now()).unwrap_err(),
            ProofError::BoxOpen
        );
        assert!(matches!(
            answer_challenge(&c.ch, &c.cx(), c.now() + 3_600_000),
            Err(ProofError::ClockSkew { .. })
        ));
        assert!(matches!(
            answer_challenge(&c.ch, &c.cx(), 0),
            Err(ProofError::ClockSkew { .. })
        ));
        let wrong_id = Challenge {
            challenge_id: "other".into(),
            ..clone_ch(&c.ch)
        };
        assert_eq!(
            names(answer_challenge(&wrong_id, &c.cx(), c.now()).unwrap_err()),
            ["challengeId"]
        );
        let late = Challenge {
            expires_at: c.ch.expires_at + 1,
            ..clone_ch(&c.ch)
        };
        assert!(matches!(
            answer_challenge(&late, &c.cx(), c.now()),
            Err(ProofError::Window(_))
        ));
    }

    #[test]
    fn clock_skew_offset_saturates_instead_of_overflowing() {
        assert_eq!(skew_offset_ms(1_000, 400), 600);
        assert_eq!(skew_offset_ms(400, 1_000), -600);
        // Values above i64::MAX must not wrap or panic; the offset saturates.
        assert_eq!(skew_offset_ms(0, u64::MAX), i64::MIN);
        assert_eq!(skew_offset_ms(u64::MAX, 0), i64::MAX);
        assert_eq!(
            skew_offset_ms(i64::MAX as u64, u64::MAX - 20_000),
            -9_223_372_036_854_755_808
        );
    }

    fn clone_ch(c: &Challenge) -> Challenge {
        Challenge {
            challenge_id: c.challenge_id.clone(),
            relay_ephemeral_public_key_b64: c.relay_ephemeral_public_key_b64.clone(),
            nonce_b64: c.nonce_b64.clone(),
            ciphertext_b64: c.ciphertext_b64.clone(),
            expires_at: c.expires_at,
        }
    }
}
