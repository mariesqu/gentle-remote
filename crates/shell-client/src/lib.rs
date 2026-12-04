//! Rust client of the Gentle Shell session bridge (EPIC-1 M1 read path).
//!
//! [`Client::connect`] checks the socket file and the peer uid, performs `hello`, and then
//! [`Client::next`] yields the ordered event stream: revisions are validated per epoch, gaps are
//! repaired with `replay` and a refused or failed repair is an error, never a success. When the
//! bridge's replay ring no longer holds the missing range the caller gets [`Item::Resync`] with a
//! fresh snapshot to rebuild from.
//!
//! The peer check is defence in depth only: it cannot tell the bridge from another process of the
//! same user. The bridge, not this client, authenticates anything that changes a session (M2).

mod client;
mod error;
mod guard;

pub use client::{Client, Config, Item};
pub use error::Error;
pub use guard::{check_peer, check_socket_file, current_uid};
