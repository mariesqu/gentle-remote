//! The Gentle Shell feed inbox writer (T39, ADR-0015): `send_prompt` action files.
//!
//! A TUI session reads action files from its private inbox,
//! `<agentDir>/desktop/inbox/<session>/<id>.json` (schema `gentle-shell.desktop-action/v1`,
//! `lib/desktop-feed-actions.ts`). This module writes one and nothing else: no read, no other
//! action kind. The caller (`serve`) has already verified who may send the prompt; any process of
//! the same user can write this inbox, which ADR-0015 accepts as residual risk, so the checks here
//! only keep a write from landing somewhere other than the session's own private folder.
//!
//! The folder and its parents are checked without following links: each must be a real directory
//! owned by the expected user, the session folder must be mode 0700 and hold the session's
//! `.owner` file (what marks a live session), and no parent may be writable by group or others.
//! The file is written under a hidden temporary name (the feed skips names starting with a dot)
//! with `O_EXCL` and mode 0600, then moved to its final name with a no-replace rename (a single
//! link at every instant, which the feed requires), which fails if that exists, so a reader
//! never sees a partial file and an existing action is never replaced.
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::guard::current_uid;

/// The longest prompt Gentle Shell accepts (`DESKTOP_ACTION_LIMITS.prompt`, in characters); the
/// bound here is in UTF-8 bytes, which is never smaller.
pub const MAX_PROMPT_BYTES: usize = 4000;
const SCHEMA: &str = "gentle-shell.desktop-action/v1";
const OWNER_FILE: &str = ".owner";

/// Why nothing was written. None carries a path or the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InboxError {
    /// The session has no inbox with an owner file: it is not a live session of this agent
    /// directory.
    #[error("the session has no live inbox")]
    NotLive,
    /// The inbox or one of its parents is a link, belongs to someone else or is not private.
    #[error("the inbox is not a private directory of this user")]
    Unsafe,
    /// The text or the action ID is one Gentle Shell would refuse.
    #[error("the prompt or action id is not acceptable")]
    BadInput,
    /// An action with this ID is already in the inbox; it was left as it is.
    #[error("an action with this id already exists")]
    Exists,
    #[error("the action file could not be written")]
    Io,
}

/// The folder name Gentle Shell gives a session: its ID when that is 1 to 64 of `A-Za-z0-9_-`,
/// else the SHA-256 of the ID in lowercase hex (`desktopFeedName`).
pub fn feed_name(session_id: &str) -> String {
    if safe_id(session_id) {
        session_id.to_owned()
    } else {
        Sha256::digest(session_id.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// `<agentDir>/desktop/inbox/<feed name>`.
pub fn inbox_dir(agent_dir: &Path, session_id: &str) -> PathBuf {
    agent_dir
        .join("desktop")
        .join("inbox")
        .join(feed_name(session_id))
}

fn safe_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Whether Gentle Shell's `send_prompt` accepts `text`: 1 to [`MAX_PROMPT_BYTES`] bytes, not
/// blank, and no control character other than the line feed and the tab (so no carriage return).
pub fn prompt_text_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_PROMPT_BYTES
        && !text.trim().is_empty()
        && !text
            .chars()
            .any(|c| matches!(c, '\u{0}'..='\u{8}' | '\u{b}'..='\u{1f}' | '\u{7f}'))
}

/// Writes a `send_prompt` action for `session_id` as the current user. `action_id` is the file
/// name stem and the action's ID (1 to 64 of `A-Za-z0-9_-`); `now_ms` is Unix milliseconds, the
/// action's `createdAt` (the feed refuses one older than 60 s).
pub fn send_prompt(
    agent_dir: &Path,
    session_id: &str,
    action_id: &str,
    text: &str,
    now_ms: u64,
) -> Result<(), InboxError> {
    send_prompt_as(
        agent_dir,
        session_id,
        action_id,
        text,
        now_ms,
        current_uid(),
    )
}

/// [`send_prompt`] expecting the folders to belong to `uid`.
pub fn send_prompt_as(
    agent_dir: &Path,
    session_id: &str,
    action_id: &str,
    text: &str,
    now_ms: u64,
    uid: u32,
) -> Result<(), InboxError> {
    if !safe_id(action_id) || !prompt_text_ok(text) {
        return Err(InboxError::BadInput);
    }
    let desktop = agent_dir.join("desktop");
    let inbox_root = desktop.join("inbox");
    let dir = inbox_dir(agent_dir, session_id);
    // Outermost first, so a missing session folder under a bad parent is `Unsafe`, not `NotLive`.
    for parent in [&desktop, &inbox_root] {
        match fs::symlink_metadata(parent) {
            Ok(meta) if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0 => {}
            Ok(_) => return Err(InboxError::Unsafe),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(InboxError::NotLive),
            Err(_) => return Err(InboxError::Io),
        }
    }
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0 => {}
        Ok(_) => return Err(InboxError::Unsafe),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(InboxError::NotLive),
        Err(_) => return Err(InboxError::Io),
    }
    match fs::symlink_metadata(dir.join(OWNER_FILE)) {
        Ok(meta) if meta.is_file() && meta.uid() == uid => {}
        Ok(_) => return Err(InboxError::Unsafe),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(InboxError::NotLive),
        Err(_) => return Err(InboxError::Io),
    }
    let body = json!({
        "schema": SCHEMA,
        "id": action_id,
        "sessionId": session_id,
        "kind": "send_prompt",
        "args": {"text": text},
        "createdAt": iso_utc(now_ms),
    })
    .to_string();
    // A name of its own per call (process and counter), so concurrent writers of one action ID
    // never share a temporary file, and a file someone else left under another name is never ours
    // to remove.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let temp = dir.join(format!(
        ".{action_id}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let target = dir.join(format!("{action_id}.json"));
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
    {
        Ok(file) => file,
        // Not created by this call, so not removed by it, and not "already delivered".
        Err(_) => return Err(InboxError::Io),
    };
    let written = (|| {
        file.write_all(body.as_bytes())?;
        file.sync_all()
    })();
    drop(file);
    let published = match written {
        Ok(()) => publish(&temp, &target),
        Err(_) => Err(InboxError::Io),
    };
    if published.is_err() {
        // The file exists because this call created it; after a rename it is gone already.
        let _ = fs::remove_file(&temp);
    }
    published
}

/// Moves `temp` to `target` in one step that fails, and changes nothing, when `target` exists.
/// The file is never visible under two names: a hard link would show the feed a link count of 2
/// for an instant, which its reader refuses (and then discards the entry for good). Where the
/// filesystem cannot do a no-replace rename the write fails closed; a replacing rename is never
/// used.
fn publish(temp: &Path, target: &Path) -> Result<(), InboxError> {
    use rustix::{
        fs::{CWD, RenameFlags, renameat_with},
        io::Errno,
    };
    match renameat_with(CWD, temp, CWD, target, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        Err(Errno::EXIST) => Err(InboxError::Exists),
        Err(_) => Err(InboxError::Io),
    }
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` for Unix milliseconds, the form `Date.parse` reads.
pub fn iso_utc(ms: u64) -> String {
    let (secs, millis) = (ms / 1000, ms % 1000);
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Days since 1970-01-01 to a civil date (proleptic Gregorian), after Howard Hinnant.
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}
