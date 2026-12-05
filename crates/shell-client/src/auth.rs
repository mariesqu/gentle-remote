//! The ADR-0018 local-channel handshake: both ends prove they share the per-session secret
//! before any other frame crosses the channel. The exchange is transport-agnostic (any async
//! buffered reader/writer pair), so the Windows named-pipe client (W5) reuses it unchanged.
//! The TypeScript bridge mirror is `packages/gentle-remote-bridge/src/handshake.ts`; both are
//! pinned to `docs/vectors/local-channel-handshake.json`.
//!
//! The secret, the nonces and the MACs never appear in an error message.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

use crate::Error;

/// The ASCII domain tag `T` of the ADR-0018 MAC input (30 bytes).
pub const DOMAIN: &[u8] = b"gentle-remote/v1/local-channel";
/// Every binary value of the exchange: 32 bytes, base64url without padding on the wire.
pub const MAC_BYTES: usize = 32;
const ROLE_HOST: &[u8] = b"host";
const ROLE_BRIDGE: &[u8] = b"bridge";
const AUTH_VERSION: u32 = 1;

/// `HMAC-SHA256(secret, T || role || H || B || C)`, byte-exact per ADR-0018: the domain tag,
/// the role (`host` or `bridge`), both nonces (the host's first in *both* MACs) and the channel
/// name, concatenated with no separators, no trailing NUL and no newline.
pub fn compute_mac(
    secret: &[u8],
    role: &[u8],
    host_nonce: &[u8],
    bridge_nonce: &[u8],
    channel: &str,
) -> [u8; MAC_BYTES] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("hmac accepts any key length");
    Mac::update(&mut mac, DOMAIN);
    Mac::update(&mut mac, role);
    Mac::update(&mut mac, host_nonce);
    Mac::update(&mut mac, bridge_nonce);
    Mac::update(&mut mac, channel.as_bytes());
    mac.finalize().into_bytes().into()
}

/// The ADR-0018 handshake frames. The `"t"` tag can never collide with a stream frame's
/// `"type"` or a command's `"cmd"`, so a handshake frame is never mistaken for one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t")]
enum AuthFrame {
    #[serde(rename = "auth.init")]
    Init { v: u32, nonce: String },
    #[serde(rename = "auth.proof")]
    Proof {
        v: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mac: Option<String>,
    },
}

/// Exactly 32 bytes of base64url without padding; anything else fails (the value is never
/// echoed into an error).
fn decode32(field: &str) -> Option<[u8; MAC_BYTES]> {
    let bytes = URL_SAFE_NO_PAD.decode(field).ok()?;
    bytes.try_into().ok()
}

fn encode32(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

async fn write_frame<W>(writer: &mut W, frame: &AuthFrame) -> Result<(), Error>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut line = serde_json::to_vec(frame).map_err(|e| Error::Protocol(e.to_string()))?;
    line.push(b'\n');
    writer.write_all(&line).await?;
    Ok(())
}

/// One line parsed as an auth frame. EOF, a line over the cap and a frame that is not the
/// expected one are all typed failures: the ADR closes the connection on anything else.
async fn read_auth_frame<R>(reader: &mut R, max_line: usize) -> Result<AuthFrame, Error>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut partial = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(Error::Closed("auth"));
        }
        let (take, found) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (available.len(), false),
        };
        if partial.len() + take > max_line {
            return Err(Error::LineTooLong { limit: max_line });
        }
        partial.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(found));
        if found {
            return serde_json::from_slice(&partial)
                .map_err(|_| Error::Auth("the frame is not an ADR-0018 auth frame".into()));
        }
    }
}

/// The host role of the exchange (ADR-0018): send `auth.init`, verify the bridge's `auth.proof`
/// in constant time, then send the host's proof. The caller bounds the whole exchange with one
/// deadline (exactly 2,000 ms from the connect, one attempt) and abandons the connection on any
/// failure. Not cancel safe: a dropped call ends the connection.
pub(crate) async fn host_exchange<R, W>(
    reader: &mut R,
    writer: &mut W,
    secret: &[u8; MAC_BYTES],
    channel: &str,
    max_line: usize,
) -> Result<(), Error>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut host_nonce = [0u8; MAC_BYTES];
    getrandom::fill(&mut host_nonce).map_err(|e| Error::Io(std::io::Error::other(e)))?;
    // 1. host → bridge: {"t":"auth.init","v":1,"nonce":H}
    write_frame(
        writer,
        &AuthFrame::Init {
            v: AUTH_VERSION,
            nonce: encode32(&host_nonce),
        },
    )
    .await?;

    // 2. bridge → host: {"t":"auth.proof","v":1,"nonce":B,"mac":MB}
    let (bridge_nonce, bridge_mac) = match read_auth_frame(reader, max_line).await? {
        AuthFrame::Proof {
            v: AUTH_VERSION,
            nonce: Some(nonce),
            mac: Some(mac),
        } => match (decode32(&nonce), decode32(&mac)) {
            (Some(nonce), Some(mac)) => (nonce, mac),
            _ => {
                return Err(Error::Auth(
                    "the bridge's proof does not carry 32-byte base64url values".into(),
                ));
            }
        },
        _ => {
            return Err(Error::Auth(
                "expected the bridge's auth.proof with its nonce and mac".into(),
            ));
        }
    };
    let expected = compute_mac(secret, ROLE_BRIDGE, &host_nonce, &bridge_nonce, channel);
    if !bool::from(expected.ct_eq(&bridge_mac)) {
        return Err(Error::Auth("the bridge's proof does not verify".into()));
    }

    // 3. host → bridge: {"t":"auth.proof","v":1,"mac":MH}
    let host_mac = compute_mac(secret, ROLE_HOST, &host_nonce, &bridge_nonce, channel);
    write_frame(
        writer,
        &AuthFrame::Proof {
            v: AUTH_VERSION,
            nonce: None,
            mac: Some(encode32(&host_mac)),
        },
    )
    .await?;
    Ok(())
}
