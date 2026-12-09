//! Session discovery: lists the live Gentle Shell sessions of this user (T10, ADR-0024).
//!
//! The bridge keeps one socket per session, `s-*.sock` in `<agentDir>/remote` (or the short
//! per-user fallback directory the bridge computes for a long agent directory). Each candidate
//! goes through [`Client::connect`], so it gets the same checks as any bridge connection: a plain
//! socket (no symlink) owned by this user with mode 0600 in a 0700 directory, a private secret
//! file, the peer uid and the ADR-0018 handshake. A socket that fails any of them, or that does
//! not answer in time, is skipped silently.
//!
//! Only the bridge's `hello` is read: no event and no transcript content is ever requested, so
//! [`SessionSummary`] cannot carry any. The hello holds the session ID, two flags and, from a
//! newer bridge, the working directory, a display title and the last activity time; an older
//! bridge omits them and those fields are `None`.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::{Client, Config};

/// Sessions returned at most.
pub const MAX_SESSIONS: usize = 64;
/// Sockets tried at most; more than [`MAX_SESSIONS`] so stale sockets do not hide live sessions.
pub const MAX_CANDIDATES: usize = 128;
/// Connects in flight at once, to stay far below the file-descriptor limit.
const CONCURRENCY: usize = 32;
/// One session's connect, handshake and hello together.
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(1);
/// The whole scan.
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest session ID accepted; a longer one is not a session of this bridge and is skipped.
const MAX_ID_BYTES: usize = 128;
/// The bridge's socket name length, `s-` + 12 hex + `.sock`, and the longest path it binds.
const SOCKET_NAME_BYTES: usize = 19;
const SAFE_PATH_BYTES: usize = 100;

/// What a session is doing, from the two flags in the bridge's hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Working,
    WaitingApproval,
    Idle,
    /// Reserved for a state the bridge reports but this client does not know.
    Unknown,
}

impl SessionState {
    /// Priority for lists and truncation: needing approval first, then working, idle, unknown.
    pub fn rank(self) -> u8 {
        match self {
            SessionState::WaitingApproval => 0,
            SessionState::Working => 1,
            SessionState::Idle => 2,
            SessionState::Unknown => 3,
        }
    }
}

/// What the scan found out about the socket directory itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirStatus {
    /// A private directory of this user, scanned.
    Ready,
    /// Not there: the bridge never ran, or no session was ever started.
    Missing,
    /// Not a plain directory with mode 0700, or not readable; nothing was scanned.
    NotPrivate,
    /// Owned by another user; nothing was scanned.
    ForeignOwner,
}

/// One scan: the sessions found and the state of the directory they came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    pub sessions: Vec<SessionSummary>,
    pub dir: DirStatus,
}

/// The explicit, provisional per-session DTO of `session.list`. No transcript content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionSummary {
    pub id: String,
    /// The session's title, else the last component of its working directory; `None` when the
    /// bridge reports neither.
    pub title_or_folder: Option<String>,
    /// The working directory, with this user's home shown as `~`; `None` when not reported.
    pub cwd_display: Option<String>,
    pub state: SessionState,
    /// Epoch ms of the most recent event the bridge saw; `None` when not reported.
    pub last_activity_ms: Option<u64>,
    /// The bridge reports only whether a prompt is open, so this is 0 or 1.
    pub pending_approvals: u32,
}

/// Bounds of one scan.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_sessions: usize,
    pub max_candidates: usize,
    pub per_session: Duration,
    pub total: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_sessions: MAX_SESSIONS,
            max_candidates: MAX_CANDIDATES,
            per_session: SESSION_TIMEOUT,
            total: TOTAL_TIMEOUT,
        }
    }
}

/// The agent directory the bridge uses: `GENTLE_PI_AGENT_HOME`, else `PI_CODING_AGENT_DIR`,
/// else `<home>/.pi/agent`. `var` reads the environment; `None` when none of them is set.
pub fn default_agent_dir(var: impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
    ["GENTLE_PI_AGENT_HOME", "PI_CODING_AGENT_DIR"]
        .iter()
        .find_map(|name| var(name).filter(|p| !p.as_os_str().is_empty()))
        .or_else(|| {
            var("HOME")
                .filter(|p| p.is_absolute())
                .map(|home| home.join(".pi").join("agent"))
        })
}

/// The directory holding the bridge's sockets for `agent_dir`, as the bridge computes it:
/// `<agent_dir>/remote`, or `<base>/gentle-remote/<sha256(agent_dir)[..10]>` when that path is too
/// long for a unix socket. `bases` are the per-user temp directories (`TMPDIR`, then
/// `XDG_RUNTIME_DIR`); the first absolute one is used.
pub fn socket_dir(agent_dir: &Path, bases: &[PathBuf]) -> PathBuf {
    let primary = join_remote(agent_dir);
    if primary.as_os_str().len() + 1 + SOCKET_NAME_BYTES <= SAFE_PATH_BYTES {
        return primary;
    }
    // The bridge hashes the agent directory as given, not its normalized form.
    let digest = hex_prefix(&Sha256::digest(agent_dir.as_os_str().as_bytes()), 10);
    match bases.iter().find(|base| base.is_absolute()) {
        Some(base) => base.join("gentle-remote").join(digest),
        None => primary,
    }
}

/// Node's `path.posix.join(agent_dir, "remote")`, which is what the bridge uses for its primary
/// directory and its length check: repeated separators collapse, `.` segments drop, `..` resolves
/// lexically (it goes nowhere at the root of an absolute path and stays at the start of a relative
/// one), and a trailing separator is dropped. The file system is never consulted.
fn join_remote(agent_dir: &Path) -> PathBuf {
    let raw = agent_dir.as_os_str().as_bytes();
    let absolute = raw.starts_with(b"/");
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in raw.split(|b| *b == b'/').chain([&b"remote"[..]]) {
        match part {
            b"" | b"." => {}
            b".." => match parts.last() {
                Some(last) if *last != b".." => {
                    parts.pop();
                }
                _ if absolute => {}
                _ => parts.push(part),
            },
            _ => parts.push(part),
        }
    }
    let mut joined = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if absolute || i > 0 {
            joined.push(b'/');
        }
        joined.extend_from_slice(part);
    }
    PathBuf::from(OsString::from_vec(joined))
}

fn hex_prefix(bytes: &[u8], len: usize) -> String {
    let mut text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    text.truncate(len);
    text
}

/// The socket directory of `agent_dir` for this process's environment (`TMPDIR`, then
/// `XDG_RUNTIME_DIR`).
pub fn session_socket_dir(agent_dir: &Path) -> PathBuf {
    let bases: Vec<PathBuf> = ["TMPDIR", "XDG_RUNTIME_DIR"]
        .iter()
        .filter_map(|name| std::env::var_os(name).map(PathBuf::from))
        .collect();
    checked_socket_dir(agent_dir, &bases, crate::current_uid())
}

/// [`socket_dir`] over the `candidates` (`TMPDIR`, then `XDG_RUNTIME_DIR`) that pass the
/// bridge's check of a fallback base, `ensureOwnedBase` in `socket-path.ts`, which its startup
/// applies to each in turn: the base must exist (a symlink is followed), be a directory, be owned
/// by `uid` and not be writable by group or others (so a shared, sticky `/tmp` is skipped). If
/// none passes the bridge refuses to start, so there is nothing to find and the primary
/// directory is returned. Read-only: unlike the bridge, nothing is created or tightened.
pub fn checked_socket_dir(agent_dir: &Path, candidates: &[PathBuf], uid: u32) -> PathBuf {
    let usable: Vec<PathBuf> = candidates
        .iter()
        .filter(|base| {
            base.is_absolute()
                && std::fs::metadata(base).is_ok_and(|meta| {
                    meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0
                })
        })
        .cloned()
        .collect();
    socket_dir(agent_dir, &usable)
}

/// Scans the sessions of `agent_dir`, with the default bounds and this process's uid.
pub async fn scan_sessions(agent_dir: &Path) -> Scan {
    scan_in(
        &session_socket_dir(agent_dir),
        Limits::default(),
        crate::current_uid(),
    )
    .await
}

/// Longest cwd or title taken from a hello, in bytes: the bridge cuts at 512, so more is not from
/// a healthy bridge and the value is dropped, not cut.
const MAX_META_BYTES: usize = 512;

/// `cwd` with `home` shown as `~`, only when `home` is an absolute path other than `/` and is a
/// whole-component prefix of `cwd` (`/home/u2` is not under `/home/u`). A trailing separator on
/// `home` is ignored.
pub fn display_cwd(cwd: &str, home: Option<&Path>) -> String {
    let home = home
        .and_then(Path::to_str)
        .map(|h| h.trim_end_matches('/'))
        .filter(|h| h.starts_with('/') && !h.is_empty());
    match home.and_then(|h| cwd.strip_prefix(h)) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{rest}"),
        _ => cwd.to_owned(),
    }
}

/// The last non-empty component of `cwd`; `None` for `/` or an empty path.
pub fn folder_name(cwd: &str) -> Option<String> {
    cwd.rsplit('/')
        .find(|part| !part.is_empty())
        .map(str::to_owned)
}

/// Unicode format characters (category Cf): soft hyphen, Arabic marks, bidi embeddings, overrides
/// and isolates, zero width, BOM, interlinear annotation, musical and tag characters. The bridge
/// removes these from a title and refuses a cwd that holds one; this host rejects them as "not
/// reported" (it never edits what it shows), so a healthy bridge never trips it.
fn is_format(c: char) -> bool {
    matches!(c,
        '\u{AD}' | '\u{600}'..='\u{605}' | '\u{61C}' | '\u{6DD}' | '\u{70F}' | '\u{8E2}'
        | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}' | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}'
        | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0001}'
        | '\u{E0020}'..='\u{E007F}')
}

/// A hello string that is safe to show: non-empty, within [`MAX_META_BYTES`], no control or
/// format characters. Never altered.
fn plain(text: Option<&str>) -> Option<&str> {
    text.filter(|t| {
        !t.is_empty()
            && t.len() <= MAX_META_BYTES
            && !t.chars().any(|c| c.is_control() || is_format(c))
    })
}

/// The title-or-folder and the cwd to show for one hello's metadata.
fn describe(
    title: Option<&str>,
    cwd: Option<&str>,
    home: Option<&Path>,
) -> (Option<String>, Option<String>) {
    // A path is shown exactly or not at all: padding with whitespace refuses it.
    let cwd = plain(cwd).filter(|c| c.starts_with('/') && c.trim() == *c);
    let title = plain(title.map(str::trim))
        .map(str::to_owned)
        .or_else(|| cwd.and_then(folder_name));
    (title, cwd.map(|c| display_cwd(c, home)))
}

/// [`scan_in`], keeping only the sessions.
pub async fn discover_in(dir: &Path, limits: Limits, uid: u32) -> Vec<SessionSummary> {
    scan_in(dir, limits, uid).await.sessions
}

/// Scans one socket directory, showing `$HOME` as `~`. Never fails: whatever cannot be read is
/// left out.
pub async fn scan_in(dir: &Path, limits: Limits, uid: u32) -> Scan {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    scan_in_with_home(dir, limits, uid, home).await
}

/// [`scan_in`] with an explicit home directory to show as `~` (`None`: show paths in full).
pub async fn scan_in_with_home(
    dir: &Path,
    limits: Limits,
    uid: u32,
    home: Option<PathBuf>,
) -> Scan {
    let dir_status = dir_status(dir, uid);
    let candidates = if dir_status == DirStatus::Ready {
        candidates(dir, limits.max_candidates)
    } else {
        Vec::new()
    };
    let config = Config {
        expected_uid: uid,
        handshake_timeout: limits.per_session,
        ..Config::default()
    };
    let mut found = Vec::new();
    // On the total budget the scan stops and keeps what it has; dropping the futures aborts the
    // connects still in flight.
    let _ = timeout(
        limits.total,
        probe_all(
            &candidates,
            &config,
            limits.per_session,
            home.as_deref(),
            &mut found,
        ),
    )
    .await;
    found.sort_by(|a, b| a.id.cmp(&b.id));
    found.dedup_by(|a, b| a.id == b.id);
    // Truncate after ranking, so the sessions that need attention are the last ones dropped.
    // Within a state the most recent activity comes first, unknown last, then the ID.
    found.sort_by(|a, b| {
        a.state
            .rank()
            .cmp(&b.state.rank())
            .then(b.last_activity_ms.cmp(&a.last_activity_ms))
            .then(a.id.cmp(&b.id))
    });
    found.truncate(limits.max_sessions);
    Scan {
        sessions: found,
        dir: dir_status,
    }
}

/// Connects to the live session `id` in `dir`: the first candidate socket that passes every
/// [`Client::connect`] check and whose hello names `id`. `None` when there is no such session, the
/// directory is not a private directory of `uid`, or the search runs out of `limits.total`. A
/// socket that fails a check is skipped exactly as in [`scan_in`], so it reads as not found. The
/// other candidates' connections are dropped.
pub async fn open_session(dir: &Path, id: &str, limits: Limits, uid: u32) -> Option<Client> {
    if dir_status(dir, uid) != DirStatus::Ready {
        return None;
    }
    let config = Config {
        expected_uid: uid,
        handshake_timeout: limits.per_session,
        ..Config::default()
    };
    let paths = candidates(dir, limits.max_candidates);
    let search = async {
        let mut pending = paths.iter();
        let mut tasks = JoinSet::new();
        loop {
            while tasks.len() < CONCURRENCY {
                let Some(path) = pending.next() else { break };
                let (path, config) = (path.clone(), config.clone());
                tasks.spawn(async move {
                    timeout(limits.per_session, Client::connect(&path, config))
                        .await
                        .ok()?
                        .ok()
                });
            }
            match tasks.join_next().await {
                Some(Ok(Some(client))) if client.hello().session_id == id => return Some(client),
                Some(_) => {}
                None => return None,
            }
        }
    };
    timeout(limits.total, search).await.ok().flatten()
}

/// Whether `dir` is a plain directory of `uid` with mode 0700, the only kind that is scanned.
fn dir_status(dir: &Path, uid: u32) -> DirStatus {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if !meta.is_dir() => DirStatus::NotPrivate,
        Ok(meta) if meta.uid() != uid => DirStatus::ForeignOwner,
        Ok(meta) if meta.mode() & 0o777 != 0o700 => DirStatus::NotPrivate,
        Ok(_) => DirStatus::Ready,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => DirStatus::Missing,
        Err(_) => DirStatus::NotPrivate,
    }
}

/// Every `s-*.sock` socket in `dir`, newest first (the socket file's modification time, then the
/// name), cut to `max`. A symlink or any other non-socket entry is not a candidate (the connect
/// checks again). The order is by priority, so a cap drops the oldest sockets, deterministically.
fn candidates(dir: &Path, max: usize) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir).map(Iterator::flatten) else {
        return Vec::new();
    };
    let mut found: Vec<((i64, i64), PathBuf)> = entries
        .filter_map(|entry| {
            // `DirEntry::metadata` does not follow a symlink.
            let meta = entry.metadata().ok()?;
            let name = entry.file_name();
            let named = name
                .to_str()
                .is_some_and(|n| n.starts_with("s-") && n.ends_with(".sock"));
            (named && meta.file_type().is_socket())
                .then(|| ((meta.mtime(), meta.mtime_nsec()), entry.path()))
        })
        .collect();
    found.sort_by(|(a_time, a), (b_time, b)| b_time.cmp(a_time).then_with(|| a.cmp(b)));
    found.truncate(max);
    found.into_iter().map(|(_, path)| path).collect()
}

/// Probes the candidates with at most [`CONCURRENCY`] in flight: each finished probe makes room
/// for the next, so one slow socket holds back only its own slot. Answers go into `found`.
async fn probe_all(
    candidates: &[PathBuf],
    config: &Config,
    per_session: Duration,
    home: Option<&Path>,
    found: &mut Vec<SessionSummary>,
) {
    let mut pending = candidates.iter();
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < CONCURRENCY {
            let Some(path) = pending.next() else { break };
            let (path, config, home) = (path.clone(), config.clone(), home.map(Path::to_owned));
            tasks.spawn(async move {
                timeout(per_session, probe(&path, config, home.as_deref()))
                    .await
                    .ok()
                    .flatten()
            });
        }
        match tasks.join_next().await {
            Some(Ok(Some(summary))) => found.push(summary),
            Some(_) => {}
            None => return,
        }
    }
}

/// One session's hello, mapped. `None` for anything that is not a healthy bridge.
async fn probe(path: &Path, config: Config, home: Option<&Path>) -> Option<SessionSummary> {
    let client = Client::connect(path, config).await.ok()?;
    let hello = client.hello();
    if hello.session_id.is_empty() || hello.session_id.len() > MAX_ID_BYTES {
        return None;
    }
    let (state, pending_approvals) = if hello.question_open {
        (SessionState::WaitingApproval, 1)
    } else if hello.working {
        (SessionState::Working, 0)
    } else {
        (SessionState::Idle, 0)
    };
    let (title_or_folder, cwd_display) =
        describe(hello.title.as_deref(), hello.cwd.as_deref(), home);
    Some(SessionSummary {
        id: hello.session_id.clone(),
        title_or_folder,
        cwd_display,
        state,
        last_activity_ms: hello.last_activity_ms,
        pending_approvals,
    })
}
