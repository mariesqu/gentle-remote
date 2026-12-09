//! A fake `SessionFeeds` shared by the serve tests: scripted sessions, with a count of the feeds
//! still open so a test can see that a bridge connection was closed.
#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use gentle_remote_host::subscribe::{
    Feed, OpenError, Opening, Position, SessionFeeds, Since, Step,
};
use serde_json::json;
use tokio::sync::mpsc;

struct State {
    epoch: String,
    revision: u64,
    tx: Option<mpsc::UnboundedSender<Step>>,
}

/// One scripted session. `push` feeds the currently open feed; `end` closes it from the
/// bridge's side.
pub struct FakeSession {
    state: Mutex<State>,
    live: AtomicUsize,
    opens: Mutex<Vec<Option<Since>>>,
}

impl FakeSession {
    /// Sends `step` to the open feed. An event or resync also moves the session's revision, which
    /// is where the next feed starts.
    pub fn push(&self, step: Step) {
        let mut state = self.state.lock().unwrap();
        if let Step::Event { revision, .. } | Step::Resync { revision, .. } = &step {
            state.revision = *revision;
        }
        if let Some(tx) = &state.tx {
            let _ = tx.send(step);
        }
    }

    pub fn event(&self, revision: u64) {
        self.event_with(revision, json!({"n": revision}));
    }

    pub fn event_with(&self, revision: u64, data: serde_json::Value) {
        let epoch = self.state.lock().unwrap().epoch.clone();
        self.push(Step::Event {
            epoch,
            revision,
            payload: json!({"kind": "message", "data": data}),
        });
    }

    /// The bridge closed the session.
    pub fn end(&self) {
        self.state.lock().unwrap().tx = None;
    }

    /// The bridge instance changed: the next feed starts at this epoch and revision.
    pub fn restart(&self, epoch: &str, revision: u64) {
        let mut state = self.state.lock().unwrap();
        state.epoch = epoch.into();
        state.revision = revision;
    }

    /// Feeds opened and not yet dropped: bridge connections still held.
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// The `since` of every open, in order.
    pub fn opens(&self) -> Vec<Option<Since>> {
        self.opens.lock().unwrap().clone()
    }

    fn open(self: &Arc<Self>, since: Option<Since>) -> Box<dyn Feed> {
        self.opens.lock().unwrap().push(since.clone());
        let mut state = self.state.lock().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        state.tx = Some(tx);
        let matches = since
            .as_ref()
            .is_some_and(|s| s.epoch == state.epoch && s.revision <= state.revision);
        let position = Position {
            epoch: state.epoch.clone(),
            revision: state.revision,
            snapshot: (!matches).then(|| json!({"working": true, "question_open": false})),
        };
        self.live.fetch_add(1, Ordering::SeqCst);
        Box::new(FakeFeed {
            rx,
            position,
            session: self.clone(),
        })
    }
}

struct FakeFeed {
    rx: mpsc::UnboundedReceiver<Step>,
    position: Position,
    session: Arc<FakeSession>,
}

impl Drop for FakeFeed {
    fn drop(&mut self) {
        self.session.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Feed for FakeFeed {
    fn position(&self) -> &Position {
        &self.position
    }

    fn next(&mut self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Step> + Send + '_>> {
        Box::pin(async move { self.rx.recv().await.unwrap_or(Step::Ended) })
    }
}

#[derive(Default)]
pub struct FakeFeeds {
    sessions: Mutex<BTreeMap<String, Arc<FakeSession>>>,
}

impl FakeFeeds {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// The session goes away: later opens find nothing.
    pub fn remove(&self, id: &str) {
        self.sessions.lock().unwrap().remove(id);
    }

    /// A live session `id` at `epoch`, `revision`.
    pub fn session(&self, id: &str, epoch: &str, revision: u64) -> Arc<FakeSession> {
        let session = Arc::new(FakeSession {
            state: Mutex::new(State {
                epoch: epoch.into(),
                revision,
                tx: None,
            }),
            live: AtomicUsize::new(0),
            opens: Mutex::new(Vec::new()),
        });
        self.sessions
            .lock()
            .unwrap()
            .insert(id.into(), session.clone());
        session
    }
}

impl SessionFeeds for FakeFeeds {
    fn open(&self, session_id: &str, since: Option<Since>) -> Opening<'_> {
        let found = self.sessions.lock().unwrap().get(session_id).cloned();
        Box::pin(std::future::ready(match found {
            Some(session) => Ok(session.open(since)),
            None => Err(OpenError::NotFound),
        }))
    }
}
