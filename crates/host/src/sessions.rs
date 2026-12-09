//! The live-session list `serve` answers `session.list` with (T10, ADR-0024): every live Gentle
//! Shell session on this Mac, for every activated phone, with no allow step.
//!
//! The source is a seam so tests need no sockets. The wire shape is provisional (EPIC-5 owns the
//! final schema) and carries no transcript content: see `docs/PROTOCOL.md`.
use std::{future::Future, path::PathBuf, pin::Pin};

use gentle_remote_shell_client::{SessionState, SessionSummary, discover_sessions};
use serde_json::{Value, json};

/// Where `session.list` gets its sessions. Read-only.
pub trait SessionSource: Send + Sync {
    fn list(&self) -> Pin<Box<dyn Future<Output = Vec<SessionSummary>> + Send + '_>>;
}

/// The bridge sockets of one agent directory.
pub struct BridgeSessions {
    agent_dir: PathBuf,
}

impl BridgeSessions {
    pub fn new(agent_dir: PathBuf) -> Self {
        Self { agent_dir }
    }
}

impl SessionSource for BridgeSessions {
    fn list(&self) -> Pin<Box<dyn Future<Output = Vec<SessionSummary>> + Send + '_>> {
        Box::pin(discover_sessions(&self.agent_dir))
    }
}

/// No sessions at all; the default of a `Serve` that was not given a source.
pub struct NoSessions;

impl SessionSource for NoSessions {
    fn list(&self) -> Pin<Box<dyn Future<Output = Vec<SessionSummary>> + Send + '_>> {
        Box::pin(std::future::ready(Vec::new()))
    }
}

/// Needing approval first, then working, then idle, then unknown; within each, the most recent
/// activity first (no known activity last), then by ID so the order is stable.
pub fn sort_for_phone(sessions: &mut [SessionSummary]) {
    let rank = |state: SessionState| match state {
        SessionState::WaitingApproval => 0,
        SessionState::Working => 1,
        SessionState::Idle => 2,
        SessionState::Unknown => 3,
    };
    sessions.sort_by(|a, b| {
        rank(a.state)
            .cmp(&rank(b.state))
            .then_with(|| b.last_activity_ms.cmp(&a.last_activity_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// The `session.list` reply for `sessions`.
pub fn reply(mut sessions: Vec<SessionSummary>) -> Value {
    sort_for_phone(&mut sessions);
    json!({"result": {"sessions": sessions}})
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
