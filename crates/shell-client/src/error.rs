use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// The socket file or its directory is not private to the expected user.
    #[error("insecure bridge socket: {0}")]
    Insecure(String),
    /// The ADR-0018 per-session secret file is missing or does not have the exact required shape
    /// (a regular 0600 file of ours holding exactly 32 bytes, never a symlink).
    #[error("bridge secret: {0}")]
    Secret(String),
    #[error("peer uid {actual} does not match the expected uid {expected}")]
    PeerMismatch { expected: u32, actual: u32 },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// The peer sent something the protocol does not allow.
    #[error("protocol violation: {0}")]
    Protocol(String),
    /// The ADR-0018 local-channel handshake failed (a bad MAC, a wrong frame or a malformed
    /// value). The connection is closed with this error; there is never a second attempt.
    #[error("local channel authentication failed: {0}")]
    Auth(String),
    #[error("a frame exceeds the {limit} byte line limit")]
    LineTooLong { limit: usize },
    /// The bridge instance changed under an open stream; reconnect for a new hello.
    #[error("epoch changed from {expected} to {got}")]
    EpochChanged { expected: String, got: String },
    /// The bridge answered a request (or the stream) with an error frame.
    #[error("bridge error {code}: {message}")]
    Server { code: String, message: String },
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
    #[error("the connection closed while waiting for {0}")]
    Closed(&'static str),
    /// A `permission_respond` failed after its command was written, so the bridge may have
    /// acted on it. It holds the failure itself. An error frame is not this: it is the bridge's own
    /// answer.
    #[error("failed after the command was sent: {0}")]
    AfterSend(Box<Error>),
    /// A previous call failed; the stream cannot be trusted any more. Reconnect.
    #[error("the client already failed; reconnect")]
    Failed,
}
