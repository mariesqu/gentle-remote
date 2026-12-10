//! Rust client of the Gentle Shell session bridge (EPIC-1 M1 read path).
//!
//! [`Client::connect`] checks the socket file and the peer uid, proves the ADR-0018
//! shared-secret handshake, performs `hello`, and then [`Client::next`] yields the ordered
//! event stream: revisions are validated per epoch, gaps are repaired with `replay` and a
//! refused or failed repair is an error, never a success. When the bridge's replay ring no
//! longer holds the missing range the caller gets [`Item::Resync`] with a fresh snapshot to
//! rebuild from.
//!
//! The peer check and the handshake are defence in depth only: they cannot tell the bridge
//! from another process of the same user. The bridge, not this client, authenticates anything
//! that changes a session (M2).

mod auth;
mod client;
mod discover;
mod error;
mod guard;
pub mod inbox;
pub mod outbox;

pub use auth::{DOMAIN, MAC_BYTES, compute_mac};
pub use client::{Client, Config, Item};
pub use discover::{
    DirStatus, Limits, MAX_CANDIDATES, MAX_SESSIONS, SESSION_TIMEOUT, Scan, SessionState,
    SessionSummary, TOTAL_TIMEOUT, checked_socket_dir, default_agent_dir, discover_in, display_cwd,
    folder_name, open_session, scan_in, scan_in_with_home, scan_sessions, session_socket_dir,
    socket_dir,
};
pub use error::Error;
pub use guard::{check_peer, check_socket_file, current_uid, read_secret, secret_and_channel};
