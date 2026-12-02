//! Relay host-proof (challenge/response) ported from the pinned
//! `@orca-cloud/relay-contract` `host-proof-transcript.ts` and the desktop host check
//! `src/main/runtime/mobile-cloud-relay/control-channel/relay-host-proof.ts`.
//! Primitives only from audited crates: crypto_box (XSalsa20-Poly1305 SalsaBox == tweetnacl box), hmac, sha2.

use base64::{engine::general_purpose::STANDARD, Engine};
use crypto_box::{aead::Aead, Nonce, PublicKey, SalsaBox, SecretKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

pub const TRANSCRIPT_DOMAIN: &str = "orca-relay-host-proof/v1";
pub const CHALLENGE_DOMAIN: &str = "orca-relay-host-challenge/v1";
const SKEW_MS: u64 = 30_000;
const MAX_WINDOW_MS: u64 = 10_000;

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
    field(&mut o, "relayEphemeralPublicKey", &i.relay_ephemeral_public_key);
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
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("hmac key");
    mac.update(&build_mac_input(transcript));
    mac.finalize().into_bytes().into()
}

/// Strict parse: name/value pairs, no trailing bytes, no duplicate names.
fn parse_fields(t: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut o = 0usize;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let rd = |o: &mut usize| -> Option<&[u8]> {
        let len = u32::from_be_bytes(t.get(*o..*o + 4)?.try_into().ok()?) as usize;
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

pub struct Challenge {
    pub challenge_id: String,
    pub relay_ephemeral_public_key_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub expires_at: u64,
}

pub struct Context {
    pub relay_origin: String,
    pub user_id: String,
    pub profile_id: String,
    pub organization_id: String,
    pub relay_host_id: String,
    pub host_public_key: [u8; 32],
    pub host_secret_key: [u8; 32],
    pub assignment_epoch: u64,
    pub previous_generation: Option<u64>,
    pub resume_requested: bool,
}

/// Returns base64 proof, or the reason the host must reject the challenge (and close).
pub fn answer_challenge(ch: &Challenge, cx: &Context, now_ms: u64) -> Result<String, String> {
    let relay_key: [u8; 32] = STANDARD
        .decode(&ch.relay_ephemeral_public_key_b64)
        .map_err(|_| "relay key b64")?
        .try_into()
        .map_err(|_| "relay key length")?;
    let nonce: [u8; 24] = STANDARD
        .decode(&ch.nonce_b64)
        .map_err(|_| "nonce b64")?
        .try_into()
        .map_err(|_| "nonce length")?;
    let ct = STANDARD.decode(&ch.ciphertext_b64).map_err(|_| "ciphertext b64")?;
    let sb = SalsaBox::new(&PublicKey::from(relay_key), &SecretKey::from(cx.host_secret_key));
    let plain = sb
        .decrypt(Nonce::from_slice(&nonce), ct.as_slice())
        .map_err(|_| "challenge box did not open".to_string())?;

    let dom = format!("{CHALLENGE_DOMAIN}\0");
    let rest = plain.strip_prefix(dom.as_bytes()).ok_or("plaintext domain")?;
    let tlen = u32::from_be_bytes(rest.get(0..4).ok_or("plaintext len")?.try_into().unwrap()) as usize;
    let body = &rest[4..];
    if body.len() != tlen + 32 {
        return Err("plaintext layout".into());
    }
    let (transcript, secret) = body.split_at(tlen);
    let secret: [u8; 32] = secret.try_into().unwrap();

    let fields = parse_fields(transcript).ok_or("transcript-structure")?;
    if fields.len() != 16 {
        return Err("transcript-structure".into());
    }
    let get = |n: &str| fields.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_slice());
    let u64f = |n: &str| -> Option<u64> { get(n).and_then(|v| v.try_into().ok()).map(u64::from_be_bytes) };
    let issued = u64f("issuedAt").ok_or("issuedAt-readable")?;
    let expires = u64f("expiresAt").ok_or("expiresAt-readable")?;
    if issued > ch.expires_at {
        return Err("issuedAt-before-expiry".into());
    }
    if ch.expires_at - issued > MAX_WINDOW_MS {
        return Err(format!("window(w={}ms)", ch.expires_at - issued));
    }
    if expires != ch.expires_at {
        return Err("expiry-consistent".into());
    }
    // Rebuild from what THIS host expects (relayOrigin = the origin it dialled) and compare bytes.
    let expected = build_transcript(&TranscriptInput {
        relay_origin: &cx.relay_origin,
        relay_ephemeral_public_key: relay_key,
        challenge_nonce: nonce,
        challenge_id: &ch.challenge_id,
        issued_at: issued,
        expires_at: ch.expires_at,
        user_id: &cx.user_id,
        profile_id: &cx.profile_id,
        organization_id: &cx.organization_id,
        relay_host_id: &cx.relay_host_id,
        host_public_key: cx.host_public_key,
        assignment_epoch: cx.assignment_epoch,
        previous_generation: cx.previous_generation,
        resume_requested: cx.resume_requested,
    });
    if expected != transcript {
        let exp_fields = parse_fields(&expected).unwrap();
        let bad: Vec<&str> = exp_fields
            .iter()
            .filter(|(k, v)| get(k) != Some(v.as_slice()))
            .map(|(k, _)| k.as_str())
            .collect();
        return Err(format!("transcript:{}", bad.join("+")));
    }
    if !(issued.saturating_sub(SKEW_MS) <= now_ms && now_ms.saturating_sub(SKEW_MS) <= ch.expires_at) {
        return Err(format!("clock_skew(offset={}ms)", now_ms as i64 - issued as i64));
    }
    Ok(STANDARD.encode(proof(&secret, transcript)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../03-e2ee-vectors/vectors/relay-host-proof.json");
        serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).unwrap()
    }
    fn hx<const N: usize>(v: &Value) -> [u8; N] {
        hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
    }
    struct Case {
        cx: Context,
        ch: Challenge,
        now: u64,
        v: Value,
    }
    fn cases() -> Vec<Case> {
        vectors()["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let i = &c["inputs"];
                let m = &c["hostChallengeMessage"];
                Case {
                    cx: Context {
                        relay_origin: i["relayOrigin"].as_str().unwrap().into(),
                        user_id: i["userId"].as_str().unwrap().into(),
                        profile_id: i["profileId"].as_str().unwrap().into(),
                        organization_id: i["organizationId"].as_str().unwrap().into(),
                        relay_host_id: i["relayHostId"].as_str().unwrap().into(),
                        host_public_key: hx(&i["hostPublicKeyHex"]),
                        host_secret_key: hx(&i["hostSecretKeyHex"]),
                        assignment_epoch: i["assignmentEpoch"].as_u64().unwrap(),
                        previous_generation: i["previousGeneration"].as_u64(),
                        resume_requested: i["resumeRequested"].as_bool().unwrap(),
                    },
                    ch: Challenge {
                        challenge_id: m["challengeId"].as_str().unwrap().into(),
                        relay_ephemeral_public_key_b64: m["relayEphemeralPublicKeyB64"].as_str().unwrap().into(),
                        nonce_b64: m["nonceB64"].as_str().unwrap().into(),
                        ciphertext_b64: m["ciphertextB64"].as_str().unwrap().into(),
                        expires_at: m["expiresAt"].as_u64().unwrap(),
                    },
                    now: i["hostNowForSkewCheck"].as_u64().unwrap(),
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
            let t = build_transcript(&TranscriptInput {
                relay_origin: &c.cx.relay_origin,
                relay_ephemeral_public_key: hx(&i["relayEphemeralPublicKeyHex"]),
                challenge_nonce: hx(&i["challengeNonceHex"]),
                challenge_id: &c.ch.challenge_id,
                issued_at: i["issuedAt"].as_u64().unwrap(),
                expires_at: i["expiresAt"].as_u64().unwrap(),
                user_id: &c.cx.user_id,
                profile_id: &c.cx.profile_id,
                organization_id: &c.cx.organization_id,
                relay_host_id: &c.cx.relay_host_id,
                host_public_key: c.cx.host_public_key,
                assignment_epoch: c.cx.assignment_epoch,
                previous_generation: c.cx.previous_generation,
                resume_requested: c.cx.resume_requested,
            });
            assert_eq!(hex::encode(&t), c.v["transcriptHex"].as_str().unwrap(), "{}", c.v["description"]);
            let secret: [u8; 32] = hx(&i["challengeSecretHex"]);
            let plain = build_challenge_plaintext(&t, &secret);
            assert_eq!(hex::encode(&plain), c.v["challengePlaintextHex"].as_str().unwrap());
            // Seal exactly like the relay does and compare to the vector ciphertext.
            let relay_sk = SecretKey::from(hx::<32>(&i["relayEphemeralSecretKeyHex"]));
            let sb = SalsaBox::new(&PublicKey::from(c.cx.host_public_key), &relay_sk);
            let nonce: [u8; 24] = hx(&i["challengeNonceHex"]);
            let ct = sb.encrypt(Nonce::from_slice(&nonce), plain.as_slice()).unwrap();
            assert_eq!(hex::encode(&ct), c.v["challengeBox"]["ciphertextHex"].as_str().unwrap());
            assert_eq!(hex::encode(build_mac_input(&t)), c.v["macInputHex"].as_str().unwrap());
            assert_eq!(hex::encode(proof(&secret, &t)), c.v["proofHex"].as_str().unwrap());
            // Host side: open + validate + answer.
            assert_eq!(answer_challenge(&c.ch, &c.cx, c.now).unwrap(), c.v["proofB64"].as_str().unwrap());
        }
    }

    #[test]
    fn host_rejects_wrong_origin_epoch_resume_flag_corruption_and_skew() {
        let c = &cases()[0];
        let mut cx = Context { relay_origin: "https://relay.example.test/".into(), ..clone_cx(&c.cx) };
        assert!(answer_challenge(&c.ch, &cx, c.now).unwrap_err().contains("relayOrigin"));
        cx = Context { assignment_epoch: 8, ..clone_cx(&c.cx) };
        assert!(answer_challenge(&c.ch, &cx, c.now).unwrap_err().contains("assignmentEpoch"));
        cx = Context { resume_requested: false, ..clone_cx(&c.cx) };
        assert!(answer_challenge(&c.ch, &cx, c.now).unwrap_err().contains("resumeRequested"));
        cx = Context { previous_generation: None, ..clone_cx(&c.cx) };
        assert!(answer_challenge(&c.ch, &cx, c.now).unwrap_err().contains("previousGeneration"));
        let mut bad = Challenge { ciphertext_b64: c.ch.ciphertext_b64.clone(), ..clone_ch(&c.ch) };
        bad.ciphertext_b64.replace_range(10..11, if &bad.ciphertext_b64[10..11] == "A" { "B" } else { "A" });
        assert_eq!(answer_challenge(&bad, &c.cx, c.now).unwrap_err(), "challenge box did not open");
        assert!(answer_challenge(&c.ch, &c.cx, c.now + 3_600_000).unwrap_err().starts_with("clock_skew"));
        assert!(answer_challenge(&c.ch, &c.cx, 0).unwrap_err().starts_with("clock_skew"));
        let wrong_id = Challenge { challenge_id: "other".into(), ..clone_ch(&c.ch) };
        assert!(answer_challenge(&wrong_id, &c.cx, c.now).unwrap_err().contains("challengeId"));
    }

    fn clone_cx(c: &Context) -> Context {
        Context {
            relay_origin: c.relay_origin.clone(),
            user_id: c.user_id.clone(),
            profile_id: c.profile_id.clone(),
            organization_id: c.organization_id.clone(),
            relay_host_id: c.relay_host_id.clone(),
            ..*c
        }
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
