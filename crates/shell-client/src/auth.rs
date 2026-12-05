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
use tokio::time::Instant;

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
/// `"type"` or a command's `"cmd"`, so a handshake frame is never mistaken for one. A frame
/// carrying any key the exchange does not name is refused, matching the bridge's exact-key
/// check: a verifying MAC must not be enough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", deny_unknown_fields)]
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
/// absolute deadline (exactly 2,000 ms from the connect, one attempt) and abandons the
/// connection on any failure. The deadline is re-checked after the verify, because an outer
/// `tokio::time::timeout` polls this future first and a buffered proof would let a ready read
/// and write finish before the timer fires. Not cancel safe: a dropped call ends the connection.
pub(crate) async fn host_exchange<R, W>(
    reader: &mut R,
    writer: &mut W,
    secret: &[u8; MAC_BYTES],
    channel: &str,
    max_line: usize,
    deadline: Instant,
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

    // A proof buffered at the deadline still wins the outer `tokio::time::timeout` poll: the
    // inner future is polled first and a ready read and write complete before the timer fires.
    // So the exchange enforces its own budget: past the deadline the host proves nothing.
    if Instant::now() >= deadline {
        return Err(Error::Timeout("auth"));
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

#[cfg(test)]
mod deadline_check {
    use super::*;

    /// The finding: a proof buffered at the deadline wins an outer `tokio::time::timeout` poll
    /// (the inner future runs first), so the write escaped the budget. Deterministic: the
    /// deadline is already past, over a duplex pair, with no outer timeout.
    #[tokio::test]
    async fn the_host_writes_no_proof_once_the_deadline_has_passed() {
        let deadline = Instant::now();
        let secret = [0x5au8; MAC_BYTES];
        let channel = "deadline";
        let (host, fake) = tokio::io::duplex(8192);
        let (host_rd, mut host_wr) = tokio::io::split(host);
        let (fake_rd, mut fake_wr) = tokio::io::split(fake);
        let mut host_rd = tokio::io::BufReader::new(host_rd);
        let mut fake_rd = tokio::io::BufReader::new(fake_rd);
        // The exchange owns its halves, so they close when it ends: the fake side sees EOF.
        let exchange = async move {
            host_exchange(&mut host_rd, &mut host_wr, &secret, channel, 1024, deadline).await
        };
        // The fake bridge: `auth.init` in, a proof that verifies out.
        let bridge = async {
            let init = read_auth_frame(&mut fake_rd, 1024)
                .await
                .expect("auth.init");
            let AuthFrame::Init { nonce, .. } = init else {
                panic!("the host did not speak first with auth.init")
            };
            let host_nonce = decode32(&nonce).expect("a 32-byte nonce");
            let bridge_nonce = [1u8; MAC_BYTES];
            let mac = compute_mac(&secret, ROLE_BRIDGE, &host_nonce, &bridge_nonce, channel);
            let frame = AuthFrame::Proof {
                v: AUTH_VERSION,
                nonce: Some(encode32(&bridge_nonce)),
                mac: Some(encode32(&mac)),
            };
            write_frame(&mut fake_wr, &frame)
                .await
                .expect("write the bridge proof");
        };
        let (result, ()) = tokio::join!(exchange, bridge);
        // No host proof before the EOF: an escaped proof would be read here first.
        let mut line = String::new();
        let read = fake_rd.read_line(&mut line).await.expect("read");
        assert_eq!(read, 0, "the host proof escaped: {line:?}");
        match result {
            Err(Error::Timeout(stage)) => assert_eq!(stage, "auth"),
            Err(other) => panic!("expected the auth deadline error, got {other:?}"),
            Ok(()) => panic!("the exchange completed past its deadline"),
        }
    }
}
