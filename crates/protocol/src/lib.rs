//! Wire types of the gentle-remote-bridge local channel (EPIC-1 M1 stream, T41 signed approvals).
//!
//! Newline-delimited JSON, one frame per line, over a per-session unix socket. The bridge
//! (`packages/gentle-remote-bridge`) writes [`Frame`]s and reads [`Command`]s. Both sides are
//! pinned to `fixtures/frames.json`; change the fixture and both implementations together.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Longest line either side may write or accept (the relay's data-path frame limit).
pub const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Bridge to client. `hello` is sent unsolicited on connect and again in answer to a `hello` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Frame {
    Hello(Hello),
    Event(Event),
    Replay(Replay),
    Gap(Gap),
    Error(ErrorFrame),
    /// The answer to a `permission_respond` command.
    PermissionResult(PermissionResult),
}

/// Deserializes an informational field leniently: a value of the wrong type is `None`, so a
/// mistyped extra never makes the whole frame (and its session) unreadable. Required fields stay strict.
fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Value::deserialize(deserializer)?;
    Ok(T::deserialize(value).ok())
}

/// Most pending approvals a hello carries (the bridge's own cap on open requests).
pub const MAX_HELLO_APPROVALS: usize = 16;

/// An approval request still open at the bridge: the `data` of its `approval` event, exactly as
/// emitted, and the revision it was emitted at (the revision a `permission_respond` signs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    pub revision: u64,
    pub data: Value,
}

/// Reads the approvals leniently: anything but a list is empty, an entry that is not a
/// `{revision, data}` with a numeric revision and an object `data` is skipped, and at most
/// `MAX_HELLO_APPROVALS` are kept.
fn lenient_approvals<'de, D>(deserializer: D) -> Result<Vec<PendingApproval>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Value::Array(entries) = Value::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    Ok(entries
        .into_iter()
        .filter_map(|entry| serde_json::from_value::<PendingApproval>(entry).ok())
        .filter(|approval| approval.data.is_object())
        .take(MAX_HELLO_APPROVALS)
        .collect())
}

/// Snapshot of the stream position: the epoch of this bridge instance, the latest revision and
/// the oldest revision a `replay` can still serve (`rev + 1` when the ring is empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub epoch: String,
    pub rev: u64,
    pub oldest_rev: u64,
    #[serde(rename = "sessionId")]
    pub session_id: String,
    pub working: bool,
    pub question_open: bool,
    /// The session's absolute working directory. Optional: an older bridge omits it.
    #[serde(
        default,
        deserialize_with = "lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub cwd: Option<String>,
    /// The session's display name, when it has one. Optional.
    #[serde(
        default,
        deserialize_with = "lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub title: Option<String>,
    /// Epoch milliseconds of the most recent event the bridge observed. Optional.
    #[serde(
        default,
        deserialize_with = "lenient",
        rename = "lastActivityMs",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_activity_ms: Option<u64>,
    /// Approval requests still open, so a client that connects late can show them. Optional:
    /// an older bridge omits it, which is an empty list.
    #[serde(
        default,
        deserialize_with = "lenient_approvals",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub approvals: Vec<PendingApproval>,
}

/// One ordered session event. `rev` increments by exactly one within an `epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub epoch: String,
    pub rev: u64,
    pub kind: String,
    pub data: Value,
}

/// Answer to a `replay` command: the retained events after the requested revision, or
/// `gap: true` (no frames) when the ring no longer holds the range and the client must resync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replay {
    pub id: String,
    pub epoch: String,
    pub gap: bool,
    pub frames: Vec<Event>,
}

/// The bridge dropped live events for this connection (it stopped reading); `rev` is the latest revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub epoch: String,
    pub rev: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorFrame {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub code: String,
    pub message: String,
}

/// The bridge's verdict on a `permission_respond` command (PROTOCOL.md, Signed phone requests).
/// A status this version does not know reads as [`PermissionStatus::Unknown`], so a newer bridge
/// never makes the frame unreadable; a client treats it as a refusal. `Unknown` is read-only: it
/// serializes as `"unknown"`, not the original status, so a writer must never emit it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionStatus {
    Resolved,
    AlreadyResolved,
    Conflict,
    Expired,
    Invalid,
    Unauthorized,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionResult {
    pub id: String,
    pub status: PermissionStatus,
}

/// The signed `permission.respond` fields exactly as the phone sent them. `host_nonce` and
/// `digest` are lowercase hex and `sig` is canonical Base64 of the DER signature; this crate
/// carries them undecoded and the bridge verifies them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRespondRequest {
    pub session_id: String,
    pub epoch: String,
    pub revision: u64,
    pub request_id: String,
    pub host_nonce: String,
    pub digest: String,
    pub decision: String,
    pub expires: u64,
    pub idem: String,
    pub sig: String,
}

/// Client to bridge. The bridge refuses any command it does not know. `permission_respond`
/// carries a signed phone response; the host has only pre-filtered it, and the bridge verifies
/// it again before it answers the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Hello {
        id: String,
    },
    Replay {
        id: String,
        after: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<String>,
    },
    PermissionRespond {
        id: String,
        /// Lowercase hex SHA-256 of the 65-byte SEC1 approval key of the signing device.
        device_fingerprint: String,
        request: PermissionRespondRequest,
    },
}
