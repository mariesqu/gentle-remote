//! The Gentle Shell feed outbox reader (T39): the answer to a `send_prompt` action.
//!
//! The feed writes every outcome of an inbox action to
//! `<agentDir>/desktop/outbox/<session>/<id>.json` (schema `gentle-shell.desktop-action-result/v1`,
//! `lib/desktop-feed-actions.ts`) and keeps it for about 10 minutes. [`wait_result`] looks for the
//! one of a given action until a deadline. It polls instead of watching the folder: the wait is
//! short and bounded, a poll every 100 ms costs one `lstat` and needs no platform watcher (no new
//! dependency, the same code on macOS and Linux), and a watch would still need the poll to cover
//! the file that was there before the watch began.
//!
//! The answer is data written by any process of the same user, so the read is as careful as the
//! inbox write. The folders are checked without following links (real directories of the
//! expected user, none writable by others, the session folder private). The file is opened
//! without following a link, must be a regular file of that user with mode exactly 0600 and a
//! single link, and is read through a 16 KiB cap. Only the fields needed are read, and the
//! feed's message text is never kept. Anything unsafe or malformed is ignored, as if the file
//! were not there, so the caller sees [`Answer::Silent`] and nothing else.
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use rustix::fs::OFlags;
use serde::Deserialize;

use crate::{guard::current_uid, inbox::feed_name};

/// The largest result file read; a larger one is ignored.
pub const MAX_RESULT_BYTES: usize = 16 * 1024;
/// How long [`wait_result`] callers wait by default.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(3);
/// The default pause between looks.
pub const DEFAULT_POLL: Duration = Duration::from_millis(100);
const SCHEMA: &str = "gentle-shell.desktop-action-result/v1";

/// Why the feed refused an action. A fixed allow-list: any other code is [`Refusal::Other`], so
/// nothing the feed wrote is ever repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Refusal {
    /// The action's `createdAt` is too old or too far ahead.
    Stale,
    QuestionOpen,
    SessionCompacting,
    InvalidAction,
    TerminalCommand,
    Other,
}

impl Refusal {
    fn from_code(code: &str) -> Self {
        match code {
            "stale" => Self::Stale,
            "question_open" => Self::QuestionOpen,
            "session_compacting" => Self::SessionCompacting,
            "invalid_action" => Self::InvalidAction,
            "terminal_command" => Self::TerminalCommand,
            _ => Self::Other,
        }
    }

    /// The static name that is printed: `feed_<code>`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Stale => "feed_stale",
            Self::QuestionOpen => "feed_question_open",
            Self::SessionCompacting => "feed_session_compacting",
            Self::InvalidAction => "feed_invalid_action",
            Self::TerminalCommand => "feed_terminal_command",
            Self::Other => "feed_other",
        }
    }
}

/// What the feed said about an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The feed took the action (`ok: true`).
    Done,
    Refused(Refusal),
    /// No usable answer before the deadline.
    Silent,
}

/// `<agentDir>/desktop/outbox/<feed name>`.
pub fn outbox_dir(agent_dir: &Path, session_id: &str) -> PathBuf {
    agent_dir
        .join("desktop")
        .join("outbox")
        .join(feed_name(session_id))
}

#[derive(Deserialize)]
struct Result {
    schema: String,
    id: String,
    #[serde(rename = "sessionId")]
    session_id: String,
    ok: bool,
    error: Option<Failure>,
    #[serde(rename = "finishedAt")]
    finished_at: String,
}

/// How much earlier than the write the feed's clock may read and still count as this write's.
const SKEW_MS: u64 = 2_000;

/// Unix milliseconds of `YYYY-MM-DDTHH:MM:SS.mmmZ` (what `Date.toISOString` writes), or `None`.
fn parse_iso_ms(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 24
        || [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'.'),
            (23, b'Z'),
        ]
        .iter()
        .any(|&(i, c)| b[i] != c)
    {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> {
        let digits = &text[from..to];
        digits
            .bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    let (year, month, day) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hour, minute, second, millis) = (num(11, 13)?, num(14, 16)?, num(17, 19)?, num(20, 23)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Civil date to days since 1970-01-01, after Howard Hinnant.
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    u64::try_from(secs * 1000 + millis).ok()
}

#[derive(Deserialize)]
struct Failure {
    code: String,
}

/// Waits up to `deadline` for the answer to `action_id`, as the current user. Only an answer
/// finished at or after `not_before_ms` (Unix milliseconds, less a 2 s skew) counts.
pub fn wait_result(
    agent_dir: &Path,
    session_id: &str,
    action_id: &str,
    deadline: Duration,
    poll: Duration,
    not_before_ms: u64,
) -> Answer {
    wait_result_as(
        agent_dir,
        session_id,
        action_id,
        deadline,
        poll,
        not_before_ms,
        current_uid(),
    )
}

/// [`wait_result`] expecting the folders and the file to belong to `uid`. Blocks the calling
/// thread; the file is looked for once more at the deadline.
pub fn wait_result_as(
    agent_dir: &Path,
    session_id: &str,
    action_id: &str,
    deadline: Duration,
    poll: Duration,
    not_before_ms: u64,
    uid: u32,
) -> Answer {
    let end = Instant::now() + deadline;
    loop {
        if let Some(answer) = read_result(agent_dir, session_id, action_id, not_before_ms, uid) {
            return answer;
        }
        let now = Instant::now();
        if now >= end {
            return Answer::Silent;
        }
        std::thread::sleep(poll.min(end - now));
    }
}

/// One look: the answer when a safe, well-formed file for this action is there.
fn read_result(
    agent_dir: &Path,
    session_id: &str,
    action_id: &str,
    not_before_ms: u64,
    uid: u32,
) -> Option<Answer> {
    let desktop = agent_dir.join("desktop");
    let root = desktop.join("outbox");
    let dir = outbox_dir(agent_dir, session_id);
    for parent in [&desktop, &root] {
        let meta = fs::symlink_metadata(parent).ok()?;
        if !(meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0) {
            return None;
        }
    }
    let meta = fs::symlink_metadata(&dir).ok()?;
    if !(meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0) {
        return None;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(dir.join(format!("{action_id}.json")))
        .ok()?;
    // The checks describe the open file, not the path.
    let meta = file.metadata().ok()?;
    if !(meta.is_file()
        && meta.uid() == uid
        && meta.mode() & 0o7777 == 0o600
        && meta.nlink() == 1
        && meta.len() <= MAX_RESULT_BYTES as u64)
    {
        return None;
    }
    let mut body = Vec::new();
    file.take(MAX_RESULT_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() > MAX_RESULT_BYTES {
        return None;
    }
    let result: Result = serde_json::from_slice(&body).ok()?;
    if result.schema != SCHEMA || result.id != action_id || result.session_id != session_id {
        return None;
    }
    // An answer from before this write (the feed keeps them for minutes, and an action ID is
    // reused by a retry) is not this write's.
    if parse_iso_ms(&result.finished_at)? < not_before_ms.saturating_sub(SKEW_MS) {
        return None;
    }
    if result.ok {
        return Some(Answer::Done);
    }
    // A refusal that names no reason is still a refusal.
    Some(Answer::Refused(
        result
            .error
            .map_or(Refusal::Other, |e| Refusal::from_code(&e.code)),
    ))
}
