//! The live-session list `serve` answers `session.list` with (T10, ADR-0024): every live Gentle
//! Shell session on this Mac, for every activated phone, with no allow step.
//!
//! The source is a seam so tests need no sockets. The wire shape is provisional (EPIC-5 owns the
//! final schema) and carries no transcript content: see `docs/PROTOCOL.md`.
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
};

use gentle_remote_shell_client::{DirStatus, SessionSummary, scan_sessions, session_socket_dir};
use serde_json::{Value, json};

/// What a source found: the sessions, and the state of the directory they came from. `dir` is
/// `None` when there is no directory to look at (the agent directory could not be found).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub sessions: Vec<SessionSummary>,
    pub dir: Option<DirStatus>,
}

impl Listing {
    /// A healthy listing of `sessions`.
    pub fn ready(sessions: Vec<SessionSummary>) -> Self {
        Self {
            sessions,
            dir: Some(DirStatus::Ready),
        }
    }

    /// The phone is told the list could not be read, as opposed to there being no sessions.
    pub fn unavailable(&self) -> bool {
        !matches!(self.dir, Some(DirStatus::Ready | DirStatus::Missing))
    }
}

/// Where `session.list` gets its sessions. Read-only.
pub trait SessionSource: Send + Sync {
    fn list(&self) -> Pin<Box<dyn Future<Output = Listing> + Send + '_>>;
}

/// The bridge sockets of one agent directory.
pub struct BridgeSessions {
    agent_dir: PathBuf,
}

impl BridgeSessions {
    pub fn new(agent_dir: PathBuf) -> Self {
        Self { agent_dir }
    }

    /// The directory scanned, for the start-up line.
    pub fn socket_dir(&self) -> PathBuf {
        session_socket_dir(&self.agent_dir)
    }
}

impl SessionSource for BridgeSessions {
    fn list(&self) -> Pin<Box<dyn Future<Output = Listing> + Send + '_>> {
        Box::pin(async move {
            let scan = scan_sessions(&self.agent_dir).await;
            Listing {
                sessions: scan.sessions,
                dir: Some(scan.dir),
            }
        })
    }
}

/// No sessions, and nothing to look at: `serve` without an agent directory. The phone is told the
/// list is unavailable.
pub struct NoAgentDir;

impl SessionSource for NoAgentDir {
    fn list(&self) -> Pin<Box<dyn Future<Output = Listing> + Send + '_>> {
        Box::pin(std::future::ready(Listing {
            sessions: Vec::new(),
            dir: None,
        }))
    }
}

/// No sessions at all; the default of a `Serve` that was not given a source.
pub struct NoSessions;

impl SessionSource for NoSessions {
    fn list(&self) -> Pin<Box<dyn Future<Output = Listing> + Send + '_>> {
        Box::pin(std::future::ready(Listing::ready(Vec::new())))
    }
}

/// Needing approval first, then working, then idle, then unknown; within each, the most recent
/// activity first (no known activity last), then by ID so the order is stable.
pub fn sort_for_phone(sessions: &mut [SessionSummary]) {
    sessions.sort_by(|a, b| {
        a.state
            .rank()
            .cmp(&b.state.rank())
            .then_with(|| b.last_activity_ms.cmp(&a.last_activity_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// The `session.list` reply. `unavailable: true` is present only when the list could not be read;
/// otherwise the reply is just `sessions`.
pub fn reply(mut listing: Listing) -> Value {
    sort_for_phone(&mut listing.sessions);
    let mut result = json!({"sessions": listing.sessions});
    if listing.unavailable() {
        result["unavailable"] = json!(true);
    }
    json!({"result": result})
}

/// `path` with `home` at its start written as `~`, for the start-up line.
pub fn tilde(path: &Path, home: Option<&Path>) -> String {
    match home.and_then(|home| path.strip_prefix(home).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".into(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gentle_remote_shell_client::SessionState;

    fn session(id: &str, state: SessionState, last: Option<u64>) -> SessionSummary {
        SessionSummary {
            id: id.into(),
            title_or_folder: None,
            cwd_display: None,
            state,
            last_activity_ms: last,
            pending_approvals: 0,
        }
    }

    #[test]
    fn approvals_first_then_working_then_idle_then_recent() {
        let mut sessions = vec![
            session("idle-new", SessionState::Idle, Some(9)),
            session("idle-old", SessionState::Idle, Some(1)),
            session("idle-none", SessionState::Idle, None),
            session("unknown", SessionState::Unknown, Some(99)),
            session("working-old", SessionState::Working, Some(2)),
            session("working-new", SessionState::Working, Some(8)),
            session("asks", SessionState::WaitingApproval, Some(0)),
            session("a-tie", SessionState::Working, Some(2)),
        ];
        sort_for_phone(&mut sessions);
        let ids: Vec<_> = sessions.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "asks",
                "working-new",
                "a-tie",
                "working-old",
                "idle-new",
                "idle-old",
                "idle-none",
                "unknown"
            ]
        );
    }

    #[test]
    fn the_reply_flags_a_list_that_could_not_be_read() {
        let flagged = |dir| {
            reply(Listing {
                sessions: vec![],
                dir,
            })
        };
        for dir in [Some(DirStatus::Ready), Some(DirStatus::Missing)] {
            assert_eq!(flagged(dir), json!({"result":{"sessions":[]}}));
        }
        for dir in [
            None,
            Some(DirStatus::NotPrivate),
            Some(DirStatus::ForeignOwner),
        ] {
            assert_eq!(
                flagged(dir),
                json!({"result":{"sessions":[],"unavailable":true}})
            );
        }
    }

    #[test]
    fn the_home_directory_is_written_as_a_tilde() {
        let home = Path::new("/home/u");
        assert_eq!(
            tilde(Path::new("/home/u/.pi/agent/remote"), Some(home)),
            "~/.pi/agent/remote"
        );
        assert_eq!(tilde(home, Some(home)), "~");
        assert_eq!(
            tilde(Path::new("/home/user2/x"), Some(home)),
            "/home/user2/x"
        );
        assert_eq!(tilde(Path::new("/run/t/x"), None), "/run/t/x");
    }
}
