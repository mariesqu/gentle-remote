//! Orca pairing offer v2, as built and parsed by pinned Orca 8e2fc87. Paths below are
//! relative to `spikes/.upstream/orca`:
//! - schema, field order, limits: `src/shared/remote-runtime/pairing/mobile-relay-pairing-offer.ts`
//! - encoder (`orca://pair?code=` + unpadded base64url JSON): `.../pairing/pairing.ts:8-20`
//! - URL and code extraction: `.../pairing/pairing.ts:33-52`, `mobile/src/pairing/pairing.ts:23-53`
//! - base64 normalisation: `.../pairing/mobile-pairing-base64.ts:3-17`
//! - size limits: `.../pairing/mobile-pairing-protocol-limits.ts:1-6`
//!
//! `hostDescriptor` is not modelled: Orca drops an unreadable one (`:87`) and ignores it
//! for pairing, so it is skipped on parse and never emitted.
use base64::{
    Engine,
    alphabet::STANDARD,
    engine::{
        DecodePaddingMode,
        general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD},
    },
};
use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use std::collections::HashSet;

const OFFER_VERSION: u8 = 2; // mobile-relay-pairing-offer.ts:11
const RELAY_VERSION: u8 = 1; // :48
const E2EE_FRAMING: u8 = 2; // :58
const MAX_INVITE_TTL_MS: u64 = 10 * 60 * 1000; // :15
const EXPIRY_SKEW_MS: u64 = 30 * 1000; // :17
const CODE_MAX: usize = 128 * 1024; // limits.ts:1
const INPUT_MAX: usize = CODE_MAX + 1024; // limits.ts:2
const ENDPOINT_MAX: usize = 16 * 1024; // limits.ts:3
const DEVICE_TOKEN_MAX: usize = 64 * 1024; // limits.ts:4
const PUBLIC_KEY_MAX: usize = 4 * 1024; // limits.ts:5
const RELAY_URL_MAX: usize = 2048; // limits.ts:6
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfferError {
    #[error("invalid pairing offer: {0}")]
    Invalid(&'static str),
}

fn bad<T>(why: &'static str) -> Result<T, OfferError> {
    Err(OfferError::Invalid(why))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Mobile,
    Runtime,
}

/// Serialised in the zod shape order (`:47-59`, then `inviteExpiresAt` at `:64`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayOffer {
    v: u8,
    pub director_url: String,
    pub cell_url: String,
    pub assignment_epoch: u64,
    pub relay_host_id: String,
    pub invite_token: String,
    e2ee_framing: u8,
    pub invite_expires_at: u64,
}

/// Serialised in the zod shape order (`:77-88`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingOffer {
    v: u8,
    pub endpoint: String,
    pub device_token: String,
    pub public_key_b64: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub paired_device_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope: Option<Scope>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub relay: Option<RelayOffer>,
}

/// zod `.optional()` accepts a missing key, never an explicit `null`.
fn present<'de, D: de::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Walks the whole JSON text and fails on a repeated key in any object, including ones
/// the schema ignores (`JSON.parse` would silently keep the last).
struct NoDuplicateKeys;

impl<'de> DeserializeSeed<'de> for NoDuplicateKeys {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for NoDuplicateKeys {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        while a.next_element_seed(NoDuplicateKeys)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        let mut seen = HashSet::new();
        while let Some(k) = a.next_key::<String>()? {
            if !seen.insert(k) {
                return Err(de::Error::custom("duplicate key"));
            }
            a.next_value_seed(NoDuplicateKeys)?;
        }
        Ok(())
    }
}

// The device token and invite token are credentials: never print them.
impl std::fmt::Debug for RelayOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayOffer")
            .field("director_url", &self.director_url)
            .field("cell_url", &self.cell_url)
            .field("relay_host_id", &self.relay_host_id)
            .field("invite_token", &"<redacted>")
            .field("invite_expires_at", &self.invite_expires_at)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PairingOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingOffer")
            .field("endpoint", &self.endpoint)
            .field("device_token", &"<redacted>")
            .field("scope", &self.scope)
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl RelayOffer {
    pub fn new(
        director_url: String,
        cell_url: String,
        assignment_epoch: u64,
        relay_host_id: String,
        invite_token: String,
        invite_expires_at: u64,
    ) -> Self {
        Self {
            v: RELAY_VERSION,
            director_url,
            cell_url,
            assignment_epoch,
            relay_host_id,
            invite_token,
            e2ee_framing: E2EE_FRAMING,
            invite_expires_at,
        }
    }
}

impl PairingOffer {
    pub fn new(
        endpoint: String,
        device_token: String,
        public_key_b64: String,
        relay: Option<RelayOffer>,
    ) -> Self {
        Self {
            v: OFFER_VERSION,
            endpoint,
            device_token,
            public_key_b64,
            paired_device_id: None,
            scope: None,
            relay,
        }
    }

    /// `gentle-remote://pair?code=<unpadded base64url JSON>` (ADR-0023: only the wrapper
    /// differs from Orca's `orca://`; the payload is unchanged). Like Orca's encoder this validates
    /// first; the expiry window is not checked here (a host builds it from its own clock).
    pub fn encode(&self) -> Result<String, OfferError> {
        self.validate(None)?;
        let json = serde_json::to_string(self).map_err(|_| OfferError::Invalid("serialise"))?;
        let code = URL_SAFE_NO_PAD.encode(json);
        if code.len() > CODE_MAX {
            return bad("offer exceeds safe size");
        }
        Ok(format!("{GENTLE_SCHEME}pair?code={code}"))
    }

    fn validate(&self, now_ms: Option<u64>) -> Result<(), OfferError> {
        if self.v != OFFER_VERSION {
            return bad("unsupported offer version");
        }
        let len_ok = |s: &str, max: usize| !s.is_empty() && s.encode_utf16().count() <= max; // JS `.length`
        if !len_ok(&self.endpoint, ENDPOINT_MAX)
            || !len_ok(&self.device_token, DEVICE_TOKEN_MAX)
            || !len_ok(&self.public_key_b64, PUBLIC_KEY_MAX)
            || self
                .paired_device_id
                .as_deref()
                .is_some_and(|s| !len_ok(s, 128))
        {
            return bad("field length");
        }
        if let Some(relay) = &self.relay {
            if self.scope == Some(Scope::Runtime) {
                return bad("relay is invalid for runtime scope"); // :90-96
            }
            if !is_canonical_key(&self.public_key_b64) {
                return bad("relay offers require a canonical 32-byte public key"); // :98-104
            }
            relay.validate(now_ms)?;
        }
        Ok(())
    }
}

impl RelayOffer {
    fn validate(&self, now_ms: Option<u64>) -> Result<(), OfferError> {
        if self.v != RELAY_VERSION || self.e2ee_framing != E2EE_FRAMING {
            return bad("unsupported relay version or framing");
        }
        if !is_canonical_https_origin(&self.director_url)
            || !is_canonical_https_origin(&self.cell_url)
        {
            return bad("expected canonical HTTPS origin");
        }
        if self.assignment_epoch > MAX_SAFE_INTEGER
            || self.invite_expires_at > MAX_SAFE_INTEGER
            || !is_b64url(&self.invite_token, 43)
            || !is_b64url(&self.relay_host_id, 16)
        {
            return bad("relay field format");
        }
        if let Some(now) = now_ms {
            let e = self.invite_expires_at;
            if e <= now || e > now.saturating_add(MAX_INVITE_TTL_MS + EXPIRY_SKEW_MS) {
                return bad("invite expiry outside the allowed window"); // :64-73
            }
        }
        Ok(())
    }
}

fn is_b64url(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// `^[A-Za-z0-9+/]{43}=$` decoding to 32 bytes that re-encode identically (`:34-44`).
fn is_canonical_key(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 44
        && b[43] == b'='
        && b[..43]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
        && base64::engine::general_purpose::STANDARD
            .decode(s)
            .is_ok_and(|d| d.len() == 32)
}

/// Exactly four decimal octets 0-255 without leading zeros: WHATWG leaves it unchanged.
fn is_canonical_dotted_quad(host: &str) -> bool {
    let mut n = 0;
    for part in host.split('.') {
        n += 1;
        let ok = !part.is_empty()
            && part.len() <= 3
            && part.bytes().all(|c| c.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
            && part.parse::<u16>().is_ok_and(|v| v <= 255);
        if !ok {
            return false;
        }
    }
    n == 4
}

/// WHATWG "ends in a number": a last label of all digits or `0x` + hex is parsed as IPv4.
fn ends_in_number(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    let digits = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    (!last.is_empty() && digits(last))
        || last
            .strip_prefix("0x")
            .is_some_and(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// `https:` origin that equals `new URL(v).origin` (`:19-32`). Deliberately narrower than
/// a URL parser: lowercase ASCII host (no IPv6 literals), optional non-default port, and
/// nothing after the authority. Anything WHATWG would rewrite is rejected, including every
/// host whose last label is numeric (`1`, `1.2.3`, `01.2.3.4`, `example.1`, `0x7f`),
/// except a canonical dotted quad such as `127.0.0.1`, which WHATWG leaves unchanged.
fn is_canonical_https_origin(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    if s.len() > RELAY_URL_MAX {
        return false;
    }
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let host_ok = !host.is_empty()
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && (is_canonical_dotted_quad(host) || !ends_in_number(host))
        && host
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-');
    let port_ok = port.is_none_or(|p| {
        !p.is_empty()
            && !p.starts_with('0')
            && p.bytes().all(|c| c.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| n <= 65535 && n != 443)
    });
    host_ok && port_ok
}

const GENTLE_SCHEME: &str = "gentle-remote://";
const ORCA_SCHEME: &str = "orca://";

/// Accepts `gentle-remote://pair?code=...`, the legacy `orca://pair?code=...`,
/// `.../pair/?code=...`, the `#code` fragment form and a bare code, as the Orca mobile app
/// does for its scheme (`mobile/src/pairing/pairing.ts:55-71`). Both schemes are matched
/// case-insensitively, like Orca's `/^orca:\/\//i`, and share one strict URL parser.
pub fn parse_pairing_code(input: &str, now_ms: u64) -> Result<PairingOffer, OfferError> {
    if input.len() > INPUT_MAX {
        return bad("input exceeds safe size");
    }
    let trimmed = input.trim();
    let prefix_len = [GENTLE_SCHEME, ORCA_SCHEME]
        .into_iter()
        .find(|s| {
            trimmed
                .get(..s.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(s))
        })
        .map(str::len);
    let code = match prefix_len {
        Some(n) => extract_code(&trimmed[n..])?,
        None => trimmed,
    };
    decode_code(code, now_ms)
}

fn extract_code(rest: &str) -> Result<&str, OfferError> {
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, tail) = rest.split_at(auth_end);
    if !host.eq_ignore_ascii_case("pair") {
        return bad("not a pairing url");
    }
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    if !matches!(&tail[..path_end], "" | "/") {
        return bad("unexpected path");
    }
    let tail = &tail[path_end..];
    let (before_hash, fragment) = match tail.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (tail, None),
    };
    let query = before_hash.strip_prefix('?').unwrap_or("");
    let code = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("code="))
        .filter(|c| !c.is_empty());
    code.or(fragment.filter(|f| !f.is_empty()))
        .map_or_else(|| bad("missing pairing code"), Ok)
}

fn decode_code(code: &str, now_ms: u64) -> Result<PairingOffer, OfferError> {
    // normalizePairingBase64: charset, `={0,2}` tail, reject len % 4 == 1, tolerate
    // missing padding and non-zero trailing bits (mobile-pairing-base64.ts:3-17).
    let body = code.trim_end_matches('=');
    if code.is_empty()
        || code.len() > CODE_MAX
        || code.len() - body.len() > 2
        || !body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+/_-".contains(&c))
        || body.len() % 4 == 1
    {
        return bad("invalid pairing code");
    }
    let std_body: String = body
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    let engine = GeneralPurpose::new(
        &STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let json = engine
        .decode(std_body)
        .map_err(|_| OfferError::Invalid("invalid pairing code"))?;
    let schema = |_| OfferError::Invalid("offer schema");
    let mut scan = serde_json::Deserializer::from_slice(&json);
    NoDuplicateKeys.deserialize(&mut scan).map_err(schema)?;
    scan.end().map_err(schema)?;
    let offer: PairingOffer = serde_json::from_slice(&json).map_err(schema)?;
    offer.validate(Some(now_ms))?;
    Ok(offer)
}
