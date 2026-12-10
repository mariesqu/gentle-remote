//! Signed phone requests (PROTOCOL "Signed phone requests"): the canonical messages the phone
//! signs, the approval content digest and the signature check. Pure functions, no I/O.
//!
//! Every message and digest is a sequence of fields, each a 4-byte big-endian length then its
//! bytes, domain tag first. Integers are 8 bytes big-endian; text is UTF-8.

use p256::PublicKey;
use p256::ecdsa::{DerSignature, Signature, VerifyingKey, signature::Verifier};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use sha2::{Digest, Sha256};

/// Domain tag of the `session.prompt` signed message.
pub const DOMAIN_PROMPT: &str = "gentle-remote/v1/session.prompt";
/// Domain tag of the `permission.respond` signed message.
pub const DOMAIN_RESPOND: &str = "gentle-remote/v1/permission.respond";
/// Domain tag of the approval content digest.
pub const DOMAIN_APPROVAL: &str = "gentle-remote/v1/approval-content";

/// The fields of a signed `session.prompt`; the prompt text enters as `SHA-256(text)`.
#[derive(Debug, Clone, Copy)]
pub struct PromptFields<'a> {
    pub host_fingerprint: &'a [u8; 32],
    pub session_id: &'a str,
    pub epoch: &'a str,
    pub revision: u64,
    pub text: &'a str,
    pub expires: u64,
    pub idem: &'a str,
}

/// What kind of pending request the bridge emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKind {
    Tool,
    AskUser,
}

impl ApprovalKind {
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::Tool => "tool",
            Self::AskUser => "ask_user",
        }
    }
}

/// The displayed content of a pending request, exactly as the phone shows it.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalContent<'a> {
    pub request_id: &'a str,
    pub kind: ApprovalKind,
    pub tool: Option<&'a str>,
    pub title: &'a str,
    pub message: &'a str,
    pub options: &'a [&'a str],
}

/// The phone's decision on a pending request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    AllowOnce,
    Deny,
    /// The zero-based index of the chosen `ask_user` option.
    Answer(u32),
}

/// The fields of a signed `permission.respond`.
#[derive(Debug, Clone, Copy)]
pub struct RespondFields<'a> {
    pub host_fingerprint: &'a [u8; 32],
    pub session_id: &'a str,
    pub epoch: &'a str,
    pub revision: u64,
    pub request_id: &'a str,
    pub host_nonce: &'a [u8; 32],
    pub digest: &'a [u8; 32],
    pub decision: Decision,
    pub expires: u64,
    pub idem: &'a str,
}

/// A malformed request (not a signature failure).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("a tool request needs a non-empty tool name and no options")]
    BadToolRequest,
    #[error("an ask_user request needs no tool name and at least one option")]
    BadAskUser,
    #[error("the decision is not valid for this request")]
    BadDecision,
}

/// Why a signature is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("the public key is not a canonical P-256 SubjectPublicKeyInfo")]
    BadKey,
    #[error("the signature is not a strict DER ECDSA signature")]
    BadEncoding,
    #[error("the signature has a high S value")]
    HighS,
    #[error("the signature does not verify")]
    BadSignature,
}

/// The bytes the phone signs for `session.prompt`.
pub fn prompt_message(f: &PromptFields<'_>) -> Vec<u8> {
    let text_hash = Sha256::digest(f.text.as_bytes());
    fields(&[
        DOMAIN_PROMPT.as_bytes(),
        f.host_fingerprint,
        f.session_id.as_bytes(),
        f.epoch.as_bytes(),
        &f.revision.to_be_bytes(),
        &text_hash,
        &f.expires.to_be_bytes(),
        f.idem.as_bytes(),
    ])
}

/// Each field as a 4-byte big-endian length then its bytes.
fn fields(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        let len = u32::try_from(p.len()).expect("a field is under 4 GiB");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// The bytes the phone signs for `permission.respond`.
pub fn respond_message(f: &RespondFields<'_>) -> Vec<u8> {
    fields(&[
        DOMAIN_RESPOND.as_bytes(),
        f.host_fingerprint,
        f.session_id.as_bytes(),
        f.epoch.as_bytes(),
        &f.revision.to_be_bytes(),
        f.request_id.as_bytes(),
        f.host_nonce,
        f.digest,
        f.decision.as_wire().as_bytes(),
        &f.expires.to_be_bytes(),
        f.idem.as_bytes(),
    ])
}

/// The approval content digest the bridge emits and the phone recomputes from what it displays.
pub fn approval_digest(c: &ApprovalContent<'_>) -> Result<[u8; 32], RequestError> {
    match c.kind {
        ApprovalKind::Tool if c.tool.is_none_or(str::is_empty) || !c.options.is_empty() => {
            return Err(RequestError::BadToolRequest);
        }
        ApprovalKind::AskUser if c.tool.is_some() || c.options.is_empty() => {
            return Err(RequestError::BadAskUser);
        }
        _ => {}
    }
    let options: Vec<&[u8]> = c.options.iter().map(|o| o.as_bytes()).collect();
    let options = fields(&options);
    let msg = fields(&[
        DOMAIN_APPROVAL.as_bytes(),
        c.request_id.as_bytes(),
        c.kind.as_wire().as_bytes(),
        c.tool.unwrap_or("").as_bytes(),
        c.title.as_bytes(),
        c.message.as_bytes(),
        &options,
    ]);
    Ok(Sha256::digest(msg).into())
}

impl Decision {
    /// The wire form: `allow_once`, `deny` or `answer:<index>`.
    pub fn as_wire(&self) -> String {
        match self {
            Self::AllowOnce => "allow_once".to_owned(),
            Self::Deny => "deny".to_owned(),
            Self::Answer(i) => format!("answer:{i}"),
        }
    }

    /// Parses the one canonical wire form of each decision.
    pub fn parse(s: &str) -> Result<Self, RequestError> {
        match s {
            "allow_once" => Ok(Self::AllowOnce),
            "deny" => Ok(Self::Deny),
            _ => {
                let index = s.strip_prefix("answer:").ok_or(RequestError::BadDecision)?;
                let canonical = index.bytes().all(|b| b.is_ascii_digit())
                    && !index.is_empty()
                    && (index == "0" || !index.starts_with('0'));
                if !canonical {
                    return Err(RequestError::BadDecision);
                }
                index
                    .parse()
                    .map(Self::Answer)
                    .map_err(|_| RequestError::BadDecision)
            }
        }
    }

    /// Whether this decision is an answer the request allows.
    pub fn fits(&self, c: &ApprovalContent<'_>) -> Result<(), RequestError> {
        let ok = match (self, c.kind) {
            (Self::AllowOnce | Self::Deny, ApprovalKind::Tool) => true,
            (Self::Answer(i), ApprovalKind::AskUser) => (*i as usize) < c.options.len(),
            _ => false,
        };
        ok.then_some(()).ok_or(RequestError::BadDecision)
    }
}

/// Verifies `sig_der` over `message` with the SPKI DER `spki`: ECDSA P-256 over SHA-256, a strict
/// DER signature, low-S only.
pub fn verify(message: &[u8], spki: &[u8], sig_der: &[u8]) -> Result<(), VerifyError> {
    let key = parse_key(spki)?;
    let der = DerSignature::from_bytes(sig_der).map_err(|_| VerifyError::BadEncoding)?;
    let sig = Signature::try_from(der).map_err(|_| VerifyError::BadEncoding)?;
    // Only the one minimal DER form is accepted.
    if sig.to_der().as_bytes() != sig_der {
        return Err(VerifyError::BadEncoding);
    }
    // High-S is reported before the signature is checked.
    if sig.normalize_s() != sig {
        return Err(VerifyError::HighS);
    }
    key.verify(message, &sig)
        .map_err(|_| VerifyError::BadSignature)
}

/// Parses an SPKI DER public key. This is the production key parser: [`verify`] calls it, and
/// it enforces the one canonical SPKI (91-byte uncompressed `prime256v1`) by re-encoding the
/// parsed key and refusing any input that differs, such as a compressed point or trailing bytes.
pub fn parse_key(spki: &[u8]) -> Result<VerifyingKey, VerifyError> {
    let bad = VerifyError::BadKey;
    let public = PublicKey::from_public_key_der(spki).map_err(|_| bad.clone())?;
    // One canonical encoding: the 91-byte uncompressed form.
    let canonical = public.to_public_key_der().map_err(|_| bad.clone())?;
    if canonical.as_bytes() != spki {
        return Err(bad);
    }
    Ok(VerifyingKey::from(public))
}
