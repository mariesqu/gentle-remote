//! Gentle P-256 connection proofs and the Orca relay host proof.
//! The legacy Orca Ed25519 protocol helpers are not used for Gentle authentication.
//! The host-proof checks mirror pinned Orca `relay-host-proof.ts`, with the 30 s clock skew
//! and 10 s window; every comparison is constant time and the secret is zeroized.
use crate::{Error, HostKeys};
use crypto_secretbox::{AeadInPlace, KeyInit, XSalsa20Poly1305};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use p256::ecdsa::{DerSignature, VerifyingKey as P256VerifyingKey, signature::Verifier};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Auth,
    Redeem,
    Register,
    ShareSend,
}

/// `"orca-device-proof/v1\0" || purpose || "\0" || transcriptHash`.
fn device_message(p: Purpose, hash: &[u8; 32]) -> Vec<u8> {
    let name = match p {
        Purpose::Auth => "auth",
        Purpose::Redeem => "redeem",
        Purpose::Register => "register",
        Purpose::ShareSend => "share-send",
    };
    [b"orca-device-proof/v1\0", name.as_bytes(), b"\0", hash].concat()
}

pub fn sign_device_proof(seed: &Zeroizing<[u8; 32]>, p: Purpose, hash: &[u8; 32]) -> [u8; 64] {
    SigningKey::from_bytes(seed)
        .sign(&device_message(p, hash))
        .to_bytes()
}

pub fn verify_device_proof(
    public: &[u8; 32],
    p: Purpose,
    hash: &[u8; 32],
    sig: &[u8; 64],
) -> Result<(), Error> {
    // verify_strict: rejects non-canonical signatures and weak (small-order) keys, so the host
    // accepts exactly one encoding of a device proof.
    VerifyingKey::from_bytes(public)
        .and_then(|k| k.verify_strict(&device_message(p, hash), &Signature::from_bytes(sig)))
        .map_err(|_| Error::BadDeviceProof)
}

/// Canonical DER SPKI size (P-256, named curve, uncompressed point).
pub const DEVICE_SPKI_LEN: usize = 91;
const AUTH_CONTEXT: &[u8] = b"gentle-remote/v1/device-proof-p256\0auth\0";

/// A validated canonical P-256 SPKI. Parsing alone does not authenticate a session.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceKey([u8; DEVICE_SPKI_LEN]);

impl DeviceKey {
    pub fn as_bytes(&self) -> &[u8; DEVICE_SPKI_LEN] {
        &self.0
    }

    pub fn from_spki(bytes: &[u8]) -> Result<Self, Error> {
        Self::parse(bytes).map(|(key, _)| key)
    }

    fn parse(bytes: &[u8]) -> Result<(Self, P256VerifyingKey), Error> {
        let bad = Error::BadDeviceProof;
        let spki = Self(bytes.try_into().map_err(|_| bad.clone())?);
        let public = p256::PublicKey::from_public_key_der(bytes).map_err(|_| bad.clone())?;
        // RustCrypto checks the algorithm, curve and point; a round trip also requires
        // the one canonical uncompressed encoding used as the registry identity.
        if public
            .to_public_key_der()
            .map_err(|_| bad.clone())?
            .as_bytes()
            != bytes
        {
            return Err(bad);
        }
        Ok((spki, P256VerifyingKey::from(public)))
    }
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceKey(<redacted>)")
    }
}

/// Verify a Gentle P-256 connection proof against the host's own transcript. No fallback.
pub fn authenticate_device(
    session_transcript_hash: &[u8; 32],
    device_public_key: &[u8],
    proof: &[u8],
) -> Result<DeviceKey, Error> {
    let bad = Error::BadDeviceProof;
    let (key, verifier) = DeviceKey::parse(device_public_key)?;
    let der = DerSignature::from_bytes(proof).map_err(|_| bad.clone())?;
    let signature = p256::ecdsa::Signature::try_from(der).map_err(|_| bad.clone())?;
    if signature.to_der().as_bytes() != proof || signature.normalize_s() != signature {
        return Err(bad);
    }
    verifier
        .verify(
            &[AUTH_CONTEXT, session_transcript_hash].concat(),
            &signature,
        )
        .map_err(|_| bad)?;
    Ok(key)
}

/// Milliseconds since the Unix epoch; injectable so skew checks never need sleeps.
pub trait Clock {
    fn now_ms(&self) -> u64;
}

pub struct SystemClock;
impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

const SKEW_MS: u64 = 30_000;
const WINDOW_MS: u64 = 10_000;
const PROOF_DOMAIN: &[u8] = b"orca-relay-host-proof/v1";
const CHALLENGE_DOMAIN: &[u8] = b"orca-relay-host-challenge/v1\0";

/// The host's own view of the connection; the challenge must match it field for field.
pub struct RelayHostContext<'a> {
    pub relay_origin: &'a str,
    pub user_id: &'a str,
    pub profile_id: &'a str,
    pub organization_id: &'a str,
    pub relay_host_id: &'a str,
    pub assignment_epoch: u64,
    pub previous_generation: Option<u64>,
    pub resume_requested: bool,
}

pub struct RelayChallenge {
    pub challenge_id: String,
    pub relay_ephemeral_public_key: [u8; 32],
    pub nonce: [u8; 24],
    /// `nacl.box` output: mac(16) || ciphertext.
    pub ciphertext: Vec<u8>,
    pub expires_at: u64,
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(head)
}

fn take_u32(rest: &mut &[u8]) -> Option<usize> {
    let b = take(rest, 4)?;
    usize::try_from(u32::from_be_bytes(b.try_into().ok()?)).ok()
}

/// The transcript carries exactly these fields, in exactly this order (spike 3 vectors).
const FIELD_ORDER: [&str; 16] = [
    "protocol",
    "version",
    "relayOrigin",
    "relayEphemeralPublicKey",
    "challengeNonce",
    "challengeId",
    "issuedAt",
    "expiresAt",
    "userId",
    "profileId",
    "organizationId",
    "relayHostId",
    "hostPublicKey",
    "assignmentEpoch",
    "previousGeneration",
    "resumeRequested",
];

/// `u32be(len(name)) || name || u32be(len(value)) || value`, no duplicates, no trailing bytes,
/// at most `FIELD_ORDER.len()` fields (bails out at the first excess one).
fn parse_fields(mut rest: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut out: Vec<(&[u8], &[u8])> = Vec::new();
    while !rest.is_empty() {
        if out.len() == FIELD_ORDER.len() {
            return None;
        }
        let n = take_u32(&mut rest)?;
        let name = take(&mut rest, n)?;
        let n = take_u32(&mut rest)?;
        let value = take(&mut rest, n)?;
        if out.iter().any(|(k, _)| *k == name) {
            return None;
        }
        out.push((name, value));
    }
    Some(out)
}

fn be64(v: Option<&[u8]>) -> Option<u64> {
    Some(u64::from_be_bytes(v?.try_into().ok()?))
}

/// Opens the relay's sealed challenge with the host key, validates every field against
/// `ctx` and the clock, and returns the 32-byte `HMAC-SHA256(secret, proofDomain||0||"ack"||0
/// || transcript)` the host answers with.
pub fn answer_relay_host_challenge(
    host: &impl HostKeys,
    challenge: &RelayChallenge,
    ctx: &RelayHostContext<'_>,
    clock: &impl Clock,
) -> Result<[u8; 32], Error> {
    let bad = Error::ChallengeInvalid;
    let (tag, body) = challenge
        .ciphertext
        .split_at_checked(16)
        .ok_or(bad("open"))?;
    let shared = host
        .shared_key(&challenge.relay_ephemeral_public_key)
        .map_err(|_| bad("open"))?;
    let mut pt = Zeroizing::new(body.to_vec());
    XSalsa20Poly1305::new(shared.as_bytes().into())
        .decrypt_in_place_detached((&challenge.nonce).into(), b"", &mut pt, tag.into())
        .map_err(|_| bad("open"))?;
    let mut rest: &[u8] = &pt;
    let framed = take(&mut rest, CHALLENGE_DOMAIN.len()).is_some_and(|d| d == CHALLENGE_DOMAIN);
    let transcript = take_u32(&mut rest).and_then(|n| take(&mut rest, n));
    let secret = take(&mut rest, 32)
        .and_then(|s| <[u8; 32]>::try_from(s).ok())
        .map(Zeroizing::new);
    let (true, Some(transcript), Some(secret), true) =
        (framed, transcript, secret, rest.is_empty())
    else {
        return Err(bad("envelope"));
    };
    let fields = parse_fields(transcript)
        .filter(|f| {
            f.len() == FIELD_ORDER.len()
                && f.iter()
                    .zip(FIELD_ORDER)
                    .all(|((name, _), want)| *name == want.as_bytes())
        })
        .ok_or(bad("structure"))?;
    let get = |k: &str| {
        fields
            .iter()
            .find(|(n, _)| *n == k.as_bytes())
            .map(|(_, v)| *v)
    };
    let (issued, expires) = (be64(get("issuedAt")), be64(get("expiresAt")));
    let prev = ctx
        .previous_generation
        .map_or(vec![], |p| p.to_be_bytes().to_vec());
    let eq = |k: &str, want: &[u8]| get(k).is_some_and(|v| bool::from(v.ct_eq(want)));
    let checks: [(&'static str, bool); 17] = [
        (
            "issuedAt",
            issued.is_some_and(|i| i <= challenge.expires_at),
        ),
        (
            "window",
            issued.is_some_and(|i| challenge.expires_at.saturating_sub(i) <= WINDOW_MS),
        ),
        ("expiry-consistent", expires == Some(challenge.expires_at)),
        ("protocol", eq("protocol", PROOF_DOMAIN)),
        ("version", eq("version", &[1])),
        (
            "relayOrigin",
            eq("relayOrigin", ctx.relay_origin.as_bytes()),
        ),
        (
            "relayEphemeralPublicKey",
            eq(
                "relayEphemeralPublicKey",
                &challenge.relay_ephemeral_public_key,
            ),
        ),
        ("challengeNonce", eq("challengeNonce", &challenge.nonce)),
        (
            "challengeId",
            eq("challengeId", challenge.challenge_id.as_bytes()),
        ),
        ("userId", eq("userId", ctx.user_id.as_bytes())),
        ("profileId", eq("profileId", ctx.profile_id.as_bytes())),
        (
            "organizationId",
            eq("organizationId", ctx.organization_id.as_bytes()),
        ),
        (
            "relayHostId",
            eq("relayHostId", ctx.relay_host_id.as_bytes()),
        ),
        ("hostPublicKey", eq("hostPublicKey", &host.public_key())),
        (
            "assignmentEpoch",
            eq("assignmentEpoch", &ctx.assignment_epoch.to_be_bytes()),
        ),
        ("previousGeneration", eq("previousGeneration", &prev)),
        (
            "resumeRequested",
            eq("resumeRequested", &[u8::from(ctx.resume_requested)]),
        ),
    ];
    if let Some((name, _)) = checks.iter().find(|(_, ok)| !ok) {
        return Err(bad(name));
    }
    // Time is diagnosed only after identity and the signed window pass (as upstream).
    let (now, issued) = (clock.now_ms(), issued.unwrap_or(0));
    if issued.saturating_sub(SKEW_MS) > now || now > challenge.expires_at.saturating_add(SKEW_MS) {
        return Err(Error::ClockSkew);
    }
    // hmac 0.12 has no `zeroize` feature: the HMAC state (keyed with the challenge secret)
    // cannot be wiped on drop. The secret itself is `Zeroizing`.
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*secret).map_err(|_| bad("secret"))?;
    mac.update(PROOF_DOMAIN);
    mac.update(b"\0ack\0");
    mac.update(transcript);
    Ok(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::{Purpose, authenticate_device, parse_fields, sign_device_proof};

    #[test]
    fn rejects_valid_legacy_auth_proof() {
        let seed = zeroize::Zeroizing::new([7; 32]);
        let hash = [8; 32];
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let proof = sign_device_proof(&seed, Purpose::Auth, &hash);
        assert_eq!(
            authenticate_device(&hash, &public, &proof),
            Err(crate::Error::BadDeviceProof)
        );
    }

    fn field(name: &str, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(name.len() as u32).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn parsing_stops_at_the_seventeenth_field_before_reading_the_rest() {
        let mut input: Vec<u8> = (0..16)
            .flat_map(|i| field(&format!("f{i}"), b"v"))
            .collect();
        assert!(
            parse_fields(&input).is_some(),
            "16 well-formed fields parse"
        );
        // A 17th field followed by bytes that are not a field at all: the parser must give up at
        // the 17th name, so the malformed tail (which would otherwise also fail) is never reached.
        input.extend(field("f16", b"v"));
        assert!(parse_fields(&input).is_none());
        // A length prefix claiming 4 GiB after the 17th field is never followed.
        input.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_fields(&input).is_none());
    }
}
