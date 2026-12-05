//! v2 `e2ee_hello` / `e2ee_ready` validation and the transcript encoding.
//! Mirrors pinned Orca 8e2fc87 `mobile-e2ee-v2-contract.ts`: exact key sets, canonical
//! standard-padded base64, framing `[2]`, payload kinds `["text","binary"]`.
use crate::Error;
use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const PROTOCOL: &str = "orca-mobile-e2ee";
const KINDS: [&str; 2] = ["text", "binary"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Direct,
    Relay(String),
}

/// `base64url(sha256(host public key))[..16]`.
pub fn relay_host_id(host_public_key: &[u8; 32]) -> String {
    let mut id = URL_SAFE_NO_PAD.encode(Sha256::digest(host_public_key));
    id.truncate(16);
    id
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub client_public_key: [u8; 32],
    pub client_nonce: [u8; 32],
    pub transport: Transport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    pub desktop_public_key: [u8; 32],
    pub client_nonce: [u8; 32],
    pub desktop_nonce: [u8; 32],
    pub transport: Transport,
}

fn bad<T>(why: &'static str) -> Result<T, Error> {
    Err(Error::Malformed(why))
}

fn parse_object(bytes: &[u8], ty: &str) -> Result<Map<String, Value>, Error> {
    let Ok(Value::Object(m)) = serde_json::from_slice(bytes) else {
        return bad("not a JSON object");
    };
    if m.get("type").and_then(Value::as_str) != Some(ty) {
        return bad("wrong message type");
    }
    // Anything that is not exactly v2 is a legacy (or unknown) handshake: never negotiated.
    if m.get("v").and_then(Value::as_u64) != Some(2) {
        return Err(Error::Legacy);
    }
    Ok(m)
}

fn exact_keys(m: &Map<String, Value>, keys: &[&str]) -> Result<(), Error> {
    if m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)) {
        Ok(())
    } else {
        bad("unexpected or missing keys")
    }
}

fn sub<'a>(m: &'a Map<String, Value>, k: &str) -> Result<&'a Map<String, Value>, Error> {
    m.get(k)
        .and_then(Value::as_object)
        .map_or_else(|| bad("expected object"), Ok)
}

fn b64_32(m: &Map<String, Value>, k: &str) -> Result<[u8; 32], Error> {
    let s = m
        .get(k)
        .and_then(Value::as_str)
        .map_or_else(|| bad("expected base64"), Ok)?;
    match STANDARD
        .decode(s)
        .ok()
        .and_then(|d| <[u8; 32]>::try_from(d).ok())
    {
        Some(b) if STANDARD.encode(b) == s => Ok(b),
        _ => bad("not canonical base64 of 32 bytes"),
    }
}

fn kinds_ok(v: Option<&Value>) -> bool {
    v.and_then(Value::as_array)
        .is_some_and(|a| a.iter().map(Value::as_str).eq(KINDS.map(Some)))
}

fn parse_context(m: &Map<String, Value>) -> Result<Transport, Error> {
    let c = sub(m, "context")?;
    let s = |k: &str| c.get(k).and_then(Value::as_str);
    if s("protocol") != Some(PROTOCOL)
        || s("initiator") != Some("mobile")
        || s("responder") != Some("desktop")
    {
        return bad("wrong context");
    }
    match s("transport") {
        Some("direct") => exact_keys(c, &["protocol", "initiator", "responder", "transport"])
            .map(|()| Transport::Direct),
        Some("relay") => {
            exact_keys(
                c,
                &[
                    "protocol",
                    "initiator",
                    "responder",
                    "transport",
                    "relayHostId",
                ],
            )?;
            match s("relayHostId") {
                Some(id)
                    if id.len() == 16
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
                {
                    Ok(Transport::Relay(id.to_owned()))
                }
                _ => bad("invalid relayHostId"),
            }
        }
        _ => bad("unknown transport"),
    }
}

fn context_json(t: &Transport) -> Value {
    let mut c = json!({"protocol": PROTOCOL, "initiator": "mobile", "responder": "desktop"});
    match t {
        Transport::Direct => c["transport"] = "direct".into(),
        Transport::Relay(id) => {
            c["transport"] = "relay".into();
            c["relayHostId"] = id.as_str().into();
        }
    }
    c
}

impl Hello {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let m = parse_object(bytes, "e2ee_hello")?;
        exact_keys(
            &m,
            &[
                "type",
                "v",
                "clientPublicKeyB64",
                "clientNonceB64",
                "capabilities",
                "context",
            ],
        )?;
        let caps = sub(&m, "capabilities")?;
        exact_keys(caps, &["framing", "payloadKinds"])?;
        if caps["framing"] != json!([2]) || !kinds_ok(caps.get("payloadKinds")) {
            return bad("unsupported capabilities");
        }
        Ok(Self {
            client_public_key: b64_32(&m, "clientPublicKeyB64")?,
            client_nonce: b64_32(&m, "clientNonceB64")?,
            transport: parse_context(&m)?,
        })
    }
}

impl Ready {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let m = parse_object(bytes, "e2ee_ready")?;
        let keys = [
            "type",
            "v",
            "desktopPublicKeyB64",
            "clientNonceB64",
            "desktopNonceB64",
            "selection",
            "context",
        ];
        exact_keys(&m, &keys)?;
        let sel = sub(&m, "selection")?;
        exact_keys(sel, &["framing", "payloadKinds"])?;
        if sel["framing"] != json!(2) || !kinds_ok(sel.get("payloadKinds")) {
            return bad("unsupported selection");
        }
        Ok(Self {
            desktop_public_key: b64_32(&m, "desktopPublicKeyB64")?,
            client_nonce: b64_32(&m, "clientNonceB64")?,
            desktop_nonce: b64_32(&m, "desktopNonceB64")?,
            transport: parse_context(&m)?,
        })
    }

    pub fn to_json(&self) -> String {
        json!({
            "type": "e2ee_ready", "v": 2,
            "desktopPublicKeyB64": STANDARD.encode(self.desktop_public_key),
            "clientNonceB64": STANDARD.encode(self.client_nonce),
            "desktopNonceB64": STANDARD.encode(self.desktop_nonce),
            "selection": {"framing": 2, "payloadKinds": KINDS},
            "context": context_json(&self.transport),
        })
        .to_string()
    }

    /// Checks this ready against the hello it answers and the host key the client pinned.
    /// Only the host key and nonce comparisons are constant time. The transport comparison
    /// is on public data and is not. The function returns at the first mismatch.
    pub fn check_against(&self, hello: &Hello, pinned_host_key: &[u8; 32]) -> Result<(), Error> {
        if !bool::from(self.desktop_public_key.ct_eq(pinned_host_key)) {
            return Err(Error::HostKeyMismatch);
        }
        if !bool::from(self.client_nonce.ct_eq(&hello.client_nonce)) {
            return Err(Error::NonceEchoMismatch);
        }
        if self.transport != hello.transport {
            return bad("context differs from hello");
        }
        Ok(())
    }
}

fn field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    for part in [name.as_bytes(), value] {
        out.extend_from_slice(
            &u32::try_from(part.len())
                .expect("field fits u32")
                .to_be_bytes(),
        );
        out.extend_from_slice(part);
    }
}

fn context_fields(out: &mut Vec<u8>, p: &str, t: &Transport) {
    let (name, id) = match t {
        Transport::Direct => ("direct", ""),
        Transport::Relay(id) => ("relay", id.as_str()),
    };
    for (k, v) in [
        ("protocol", PROTOCOL),
        ("initiator", "mobile"),
        ("responder", "desktop"),
        ("transport", name),
        ("relay-host-id", id),
    ] {
        field(out, &format!("{p}.context.{k}"), v.as_bytes());
    }
}

/// The 24-field v2 transcript (1347 bytes in the vectors). Direct transport encodes
/// `relay-host-id` as a zero-length value.
pub fn transcript(hello: &Hello, ready: &Ready) -> Vec<u8> {
    let mut kinds = 2u32.to_be_bytes().to_vec();
    for k in KINDS {
        kinds.extend_from_slice(&(k.len() as u32).to_be_bytes());
        kinds.extend_from_slice(k.as_bytes());
    }
    let (m, d) = ("mobile-to-desktop", "desktop-to-mobile");
    let mut t = Vec::new();
    field(&mut t, "domain", b"orca-mobile-e2ee/v2/transcript");
    field(&mut t, &format!("{m}.type"), b"e2ee_hello");
    field(&mut t, &format!("{m}.version"), &2u32.to_be_bytes());
    field(
        &mut t,
        &format!("{m}.client-public-key"),
        &hello.client_public_key,
    );
    field(&mut t, &format!("{m}.client-nonce"), &hello.client_nonce);
    field(
        &mut t,
        &format!("{m}.capabilities.framing"),
        &[0, 0, 0, 1, 0, 0, 0, 2],
    );
    field(&mut t, &format!("{m}.capabilities.payload-kinds"), &kinds);
    context_fields(&mut t, m, &hello.transport);
    field(&mut t, &format!("{d}.type"), b"e2ee_ready");
    field(&mut t, &format!("{d}.version"), &2u32.to_be_bytes());
    field(
        &mut t,
        &format!("{d}.desktop-public-key"),
        &ready.desktop_public_key,
    );
    field(
        &mut t,
        &format!("{d}.client-nonce-echo"),
        &ready.client_nonce,
    );
    field(&mut t, &format!("{d}.desktop-nonce"), &ready.desktop_nonce);
    field(
        &mut t,
        &format!("{d}.selection.framing"),
        &2u32.to_be_bytes(),
    );
    field(&mut t, &format!("{d}.selection.payload-kinds"), &kinds);
    context_fields(&mut t, d, &ready.transport);
    t
}
