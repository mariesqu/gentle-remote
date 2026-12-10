//! The session event feeds behind `session.subscribe` (T11a): one read-only stream per live
//! session, and the explicit DTOs a phone is sent from it.
//!
//! The seam is [`SessionFeeds`] (open a session's feed) and [`Feed`] (its position, then its
//! steps), so `serve` can be tested without sockets. [`BridgeFeeds`] is the real source: it
//! finds the session through the same discovery as `session.list` and follows it through
//! `shell-client`, so every socket, secret, peer-uid and handshake check applies.
//!
//! Content: a [`Step::Event`] payload is the bridge's `{kind, data}`, forwarded as it is. The
//! bridge is the redaction point: it builds `data` from explicit DTOs and strips secrets before
//! anything leaves the process, and this host adds no mapping of raw Pi events. The snapshot is
//! only the two flags, never a path or title (`session.list` already carries those). Nothing here
//! logs or formats a payload, and errors are reduced to a step without their text. The wire
//! shape is provisional (EPIC-5 owns the final schema): see `docs/PROTOCOL.md`.
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
};

use gentle_remote_protocol::Hello;
use gentle_remote_shell_client::{
    Client, Error, Item, Limits, current_uid, open_session, session_socket_dir,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    sync::{
        Notify,
        mpsc::{self, error::TrySendError},
    },
    task::{AbortHandle, JoinSet},
};

/// Subscriptions one phone may hold at once; one more is refused as `busy`.
pub const MAX_SUBSCRIPTIONS: usize = 4;
/// Frames queued between a phone's feeds and its socket, and the summed serialized size of
/// them. Each subscription may use an equal share of both (a quarter), so one chatty session
/// cannot push another into a resync. A subscription that falls behind its share gets a resync
/// from a fresh snapshot instead of an ever longer queue.
pub const QUEUE_FRAMES: usize = 256;
pub const QUEUE_BYTES: usize = 8 << 20;
/// The largest event frame forwarded. A larger one is sent as `session.event` with
/// `"payload":null,"truncated":true`: its revision still counts, so the sequence has no gap and
/// no resync (which could not bring the content back anyway) is needed.
pub const MAX_EVENT_BYTES: usize = 1 << 20;
/// One slot per subscription is kept for its one control frame (snapshot or end), so the
/// shares together never exceed the channel and a frame under its share never finds it full.
const SHARE_FRAMES: usize = QUEUE_FRAMES / MAX_SUBSCRIPTIONS - 1;
const SHARE_BYTES: usize = QUEUE_BYTES / MAX_SUBSCRIPTIONS;
/// The history a fresh subscription starts with: at most this many of the newest events and
/// this many serialized bytes, and never more than fits the subscription's queue share (less a
/// few slots of headroom for live events arriving meanwhile), so the resync is never dropped and
/// the backfill alone never sends the subscription "behind".
pub const BACKFILL_MAX_EVENTS: u64 = 200;
pub const BACKFILL_MAX_BYTES: usize = 512 * 1024;
const BACKFILL_SHARE_EVENTS: u64 = SHARE_FRAMES as u64 - 1 - 8;
/// Longest session ID accepted from a phone, like the list's.
const MAX_ID_BYTES: usize = 128;

/// What a phone already holds: the epoch and the last revision it applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Since {
    pub epoch: String,
    pub revision: u64,
}

/// Where a feed starts. `snapshot` is `Some` when the phone must rebuild from it (a fresh
/// subscription, or a `since` that does not match); `None` when the feed replays from the
/// phone's own `since`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    pub epoch: String,
    pub revision: u64,
    pub snapshot: Option<Value>,
}

/// One thing a feed produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The next ordered event of the current epoch; `payload` is `{kind, data}`.
    Event {
        epoch: String,
        revision: u64,
        payload: Value,
    },
    /// Events were lost: rebuild from this snapshot; the feed continues after `revision`.
    Resync {
        epoch: String,
        revision: u64,
        snapshot: Value,
    },
    /// The bridge instance changed under the feed: open it again for a new snapshot.
    Reopen,
    /// The bridge closed the session, or the feed failed and cannot continue.
    Ended,
}

/// Why a feed could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// No live session has that ID. A bridge socket that fails a connection check is skipped
    /// by discovery exactly as in `session.list`, so it reads as not found too.
    NotFound,
}

/// A session's stream, from its [`Position`] on.
pub trait Feed: Send {
    fn position(&self) -> &Position;

    /// The next step. Cancel safe: a dropped call loses nothing.
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Step> + Send + '_>>;
}

/// A feed being opened.
pub type Opening<'a> = Pin<Box<dyn Future<Output = Result<Box<dyn Feed>, OpenError>> + Send + 'a>>;

/// Opens feeds. Read-only.
pub trait SessionFeeds: Send + Sync {
    /// Opens the feed of the live session `session_id`. With a `since` that matches the
    /// bridge's epoch (and is not ahead of it) the feed replays from there; otherwise it starts
    /// with a snapshot.
    fn open(&self, session_id: &str, since: Option<Since>) -> Opening<'_>;
}

/// No sessions to follow: the default of a `Serve` without a feed source.
pub struct NoFeeds;

impl SessionFeeds for NoFeeds {
    fn open(&self, _session_id: &str, _since: Option<Since>) -> Opening<'_> {
        Box::pin(std::future::ready(Err(OpenError::NotFound)))
    }
}

/// The bridge sockets of one socket directory.
pub struct BridgeFeeds {
    socket_dir: PathBuf,
}

impl BridgeFeeds {
    /// The feeds of the sessions of `agent_dir`, found where `session.list` finds them.
    pub fn new(agent_dir: &std::path::Path) -> Self {
        Self::in_dir(session_socket_dir(agent_dir))
    }

    /// The feeds of the sockets in `socket_dir`.
    pub fn in_dir(socket_dir: PathBuf) -> Self {
        Self { socket_dir }
    }
}

impl SessionFeeds for BridgeFeeds {
    fn open(&self, session_id: &str, since: Option<Since>) -> Opening<'_> {
        let session_id = session_id.to_owned();
        Box::pin(async move {
            let mut client = open_session(
                &self.socket_dir,
                &session_id,
                Limits::default(),
                current_uid(),
            )
            .await
            .ok_or(OpenError::NotFound)?;
            let hello = client.hello().clone();
            let replay = since.filter(|s| s.epoch == hello.epoch && s.revision <= hello.rev);
            if let Some(since) = &replay {
                client
                    .replay_from(since.revision)
                    .map_err(|_| OpenError::NotFound)?;
            }
            let (revision, ready) = if replay.is_none() {
                match backfill(&mut client, &hello, &session_id).await {
                    Some(found) => found,
                    // A bridge that cannot replay: the connection is no longer usable, so
                    // start again without history (today's behaviour).
                    None => {
                        drop(client);
                        return self.open_plain(&session_id).await;
                    }
                }
            } else {
                (hello.rev, VecDeque::new())
            };
            let position = Position {
                epoch: hello.epoch.clone(),
                revision,
                snapshot: replay.is_none().then(|| snapshot_dto(&hello)),
            };
            Ok(Box::new(BridgeFeed {
                client,
                position,
                ready,
            }) as Box<dyn Feed>)
        })
    }
}

impl BridgeFeeds {
    /// A fresh feed with no history, for a bridge that cannot backfill.
    async fn open_plain(&self, session_id: &str) -> Result<Box<dyn Feed>, OpenError> {
        let client = open_session(
            &self.socket_dir,
            session_id,
            Limits::default(),
            current_uid(),
        )
        .await
        .ok_or(OpenError::NotFound)?;
        let hello = client.hello().clone();
        let position = Position {
            epoch: hello.epoch.clone(),
            revision: hello.rev,
            snapshot: Some(snapshot_dto(&hello)),
        };
        Ok(Box::new(BridgeFeed {
            client,
            position,
            ready: VecDeque::new(),
        }))
    }
}

/// Reads the bridge's recent events for a fresh subscription: the held range, the newest
/// [`BACKFILL_MAX_EVENTS`] at most, no more than the queue share takes and no more than
/// [`BACKFILL_MAX_BYTES`]. Returns the revision the resync sits at (the one before the first kept
/// event) and the kept events, oldest first; `None` when the bridge did not serve the replay as an
/// unbroken run. The events are the bridge's redacted `{kind, data}`, untouched.
async fn backfill(
    client: &mut Client,
    hello: &Hello,
    session_id: &str,
) -> Option<(u64, VecDeque<Step>)> {
    let wanted = BACKFILL_MAX_EVENTS.min(BACKFILL_SHARE_EVENTS);
    let start = hello
        .oldest_rev
        .saturating_sub(1)
        .max(hello.rev.saturating_sub(wanted));
    if start >= hello.rev {
        return Some((hello.rev, VecDeque::new()));
    }
    client.replay_from(start).ok()?;
    let mut steps = Vec::new();
    let mut sizes = Vec::new();
    for expected in start + 1..=hello.rev {
        let Ok(Some(Item::Event(e))) = client.next().await else {
            return None;
        };
        if e.rev != expected || e.epoch != hello.epoch {
            return None;
        }
        let payload = json!({"kind": e.kind, "data": e.data});
        // An oversize event goes out as its short truncated form, so it counts as that.
        let cost = event_frame(session_id, &e.epoch, e.rev, &payload)
            .to_string()
            .len();
        sizes.push(if cost > MAX_EVENT_BYTES {
            truncated_frame(session_id, &e.epoch, e.rev)
                .to_string()
                .len()
        } else {
            cost
        });
        steps.push(Step::Event {
            epoch: e.epoch,
            revision: e.rev,
            payload,
        });
    }
    let kept = newest_within(&sizes, BACKFILL_MAX_BYTES);
    let steps: VecDeque<Step> = steps.split_off(steps.len() - kept).into();
    Some((hello.rev - kept as u64, steps))
}

struct BridgeFeed {
    client: Client,
    position: Position,
    /// Backfilled events not yet handed out, oldest first.
    ready: VecDeque<Step>,
}

impl Feed for BridgeFeed {
    fn position(&self) -> &Position {
        &self.position
    }

    fn next(&mut self) -> Pin<Box<dyn Future<Output = Step> + Send + '_>> {
        Box::pin(async move {
            if let Some(step) = self.ready.pop_front() {
                return step;
            }
            match self.client.next().await {
                Ok(Some(Item::Event(e))) => Step::Event {
                    epoch: e.epoch,
                    revision: e.rev,
                    payload: json!({"kind": e.kind, "data": e.data}),
                },
                Ok(Some(Item::Resync(h))) => Step::Resync {
                    snapshot: snapshot_dto(&h),
                    epoch: h.epoch,
                    revision: h.rev,
                },
                Err(Error::EpochChanged { .. }) => Step::Reopen,
                Ok(None) | Err(_) => Step::Ended,
            }
        })
    }
}

/// The most one pending approval may take in a snapshot, serialized. The bridge bounds a request
/// to about 8 KiB of message plus 16 options of 256 bytes and a title; this leaves room for that.
/// With the cap of 16 approvals a snapshot stays far inside one 1 MiB frame.
pub const MAX_APPROVAL_BYTES: usize = 16 * 1024;

/// How many of the newest frames (sizes oldest first) fit `budget` bytes.
fn newest_within(sizes: &[usize], budget: usize) -> usize {
    let mut total = 0usize;
    let mut kept = 0;
    for size in sizes.iter().rev() {
        total = total.saturating_add(*size);
        if total > budget {
            break;
        }
        kept += 1;
    }
    kept
}

/// The snapshot a phone rebuilds from: the two flags of the bridge's hello and the approvals still
/// open (`[{revision, data}]`, empty for a bridge that reports none), nothing else. An approval
/// over its size bound is left out, not cut: a request is shown exactly or not at all.
pub fn snapshot_dto(hello: &Hello) -> Value {
    let approvals: Vec<Value> = hello
        .approvals
        .iter()
        .filter(|a| a.data.to_string().len() <= MAX_APPROVAL_BYTES)
        .map(|a| json!({"revision": a.revision, "data": a.data}))
        .collect();
    json!({"working": hello.working, "question_open": hello.question_open, "approvals": approvals})
}

/// `{event:"session.event", ...}`: one ordered event.
pub fn event_frame(session_id: &str, epoch: &str, revision: u64, payload: &Value) -> Value {
    json!({"event": "session.event", "session_id": session_id, "epoch": epoch,
           "revision": revision, "payload": payload})
}

/// `{event:"session.resync", ...}`: rebuild from the snapshot.
pub fn resync_frame(session_id: &str, epoch: &str, revision: u64, snapshot: &Value) -> Value {
    json!({"event": "session.resync", "session_id": session_id, "epoch": epoch,
           "revision": revision, "snapshot": snapshot})
}

/// `{event:"session.ended", ...}`: the session's bridge went away.
pub fn ended_frame(session_id: &str) -> Value {
    json!({"event": "session.ended", "session_id": session_id})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscribeParams {
    session_id: String,
    since: Option<SinceParam>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SinceParam {
    epoch: String,
    revision: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsubscribeParams {
    session_id: String,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_BYTES
}

/// What one subscription has queued: frames and serialized bytes.
#[derive(Default)]
struct Share {
    frames: AtomicUsize,
    bytes: AtomicUsize,
    /// Signalled whenever the connection takes one of this subscription's frames.
    drained: Notify,
}

/// A frame of one subscription and the cost counted against its share.
struct Pushed {
    frame: Value,
    cost: usize,
}

/// One subscription's way into its own queue. Each subscription has a channel of its own, so
/// removing one drops its queued frames at once and they can never crowd out another.
struct Lane {
    session_id: String,
    share: Arc<Share>,
    tx: mpsc::Sender<Pushed>,
}

enum Queued {
    Yes,
    /// Over this subscription's share.
    Behind,
    Closed,
}

/// `frame` and its serialized size, measured once.
fn sized(frame: Value) -> (Value, usize) {
    let cost = frame.to_string().len();
    (frame, cost)
}

impl Lane {
    /// A control frame (snapshot or end), counted against the share like any other.
    fn control(&self, frame: Value) -> Pushed {
        let (frame, cost) = sized(frame);
        self.share.frames.fetch_add(1, Ordering::SeqCst);
        self.share.bytes.fetch_add(cost, Ordering::SeqCst);
        Pushed { frame, cost }
    }

    /// Queues `frame` (of serialized size `cost`) if it fits this subscription's share; never
    /// waits.
    fn enqueue(&self, frame: Value, cost: usize) -> Queued {
        let share = &self.share;
        if share.frames.load(Ordering::SeqCst) >= SHARE_FRAMES
            || share.bytes.load(Ordering::SeqCst) + cost > SHARE_BYTES
        {
            return Queued::Behind;
        }
        share.frames.fetch_add(1, Ordering::SeqCst);
        share.bytes.fetch_add(cost, Ordering::SeqCst);
        match self.tx.try_send(Pushed { frame, cost }) {
            Ok(()) => Queued::Yes,
            Err(error) => {
                share.frames.fetch_sub(1, Ordering::SeqCst);
                share.bytes.fetch_sub(cost, Ordering::SeqCst);
                match error {
                    TrySendError::Full(_) => Queued::Behind,
                    TrySendError::Closed(_) => Queued::Closed,
                }
            }
        }
    }
}

struct Sub {
    abort: AbortHandle,
    rx: mpsc::Receiver<Pushed>,
    share: Arc<Share>,
}

/// One phone's subscriptions: a task per session reads its feed into that subscription's own
/// bounded queue, and the connection writes what comes out of them in turn. Dropping this aborts
/// every task, which closes every feed, so a connection that ends for any reason (disconnect,
/// revocation, reload) leaves no bridge connection behind.
#[derive(Default)]
pub struct Subscriptions {
    active: BTreeMap<String, Sub>,
    tasks: JoinSet<()>,
    /// Where the next [`Self::next_push`] starts looking, so a chatty session cannot starve the rest.
    turn: usize,
}

impl Subscriptions {
    /// Whether the phone follows nothing (and so the idle deadline applies).
    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    /// `session.subscribe`: the reply to send. The first frames are pushed after it, never before.
    pub async fn subscribe(&mut self, feeds: &Arc<dyn SessionFeeds>, params: &Value) -> Value {
        while self.tasks.try_join_next().is_some() {}
        let Ok(SubscribeParams { session_id, since }) =
            serde_json::from_value::<SubscribeParams>(params.clone())
        else {
            return json!({"error": "invalid"});
        };
        if !valid_id(&session_id) {
            return json!({"error": "invalid"});
        }
        if !self.active.contains_key(&session_id) && self.active.len() >= MAX_SUBSCRIPTIONS {
            return json!({"error": "busy"});
        }
        let since = since.map(|s| Since {
            epoch: s.epoch,
            revision: s.revision,
        });
        let Ok(feed) = feeds.open(&session_id, since).await else {
            return json!({"error": "not_found"});
        };
        let position = feed.position().clone();
        self.stop(&session_id);
        let (tx, rx) = mpsc::channel(QUEUE_FRAMES / MAX_SUBSCRIPTIONS);
        let share = Arc::<Share>::default();
        let lane = Lane {
            session_id: session_id.clone(),
            share: share.clone(),
            tx,
        };
        let abort = self.tasks.spawn(follow(feeds.clone(), lane, feed));
        self.active.insert(session_id, Sub { abort, rx, share });
        json!({"result": {"subscribed": true, "epoch": position.epoch,
                         "revision": position.revision}})
    }

    /// `session.unsubscribe`: the reply to send. Queued frames of the session are dropped.
    pub fn unsubscribe(&mut self, params: &Value) -> Value {
        let Ok(UnsubscribeParams { session_id }) =
            serde_json::from_value::<UnsubscribeParams>(params.clone())
        else {
            return json!({"error": "invalid"});
        };
        if self.stop(&session_id) {
            json!({"result": {"unsubscribed": true}})
        } else {
            json!({"error": "not_found"})
        }
    }

    fn stop(&mut self, session_id: &str) -> bool {
        let Some(sub) = self.active.remove(session_id) else {
            return false;
        };
        sub.abort.abort();
        true
    }

    /// The next frame of a current subscription. A `session.ended` also ends the subscription.
    /// Cancel safe.
    pub async fn next_push(&mut self) -> Value {
        let (session_id, pushed, share) = std::future::poll_fn(|cx| {
            let count = self.active.len();
            for step in 0..count {
                let at = (self.turn + step) % count;
                let Some((id, sub)) = self.active.iter_mut().nth(at) else {
                    break;
                };
                if let Poll::Ready(Some(pushed)) = sub.rx.poll_recv(cx) {
                    self.turn = at + 1;
                    return Poll::Ready((id.clone(), pushed, sub.share.clone()));
                }
            }
            Poll::Pending
        })
        .await;
        share.frames.fetch_sub(1, Ordering::SeqCst);
        share.bytes.fetch_sub(pushed.cost, Ordering::SeqCst);
        share.drained.notify_waiters();
        if pushed.frame["event"] == "session.ended" {
            self.active.remove(&session_id);
        }
        pushed.frame
    }
}

/// `{event:"session.event", ..., payload:null, truncated:true}`: an event over [`MAX_EVENT_BYTES`].
fn truncated_frame(session_id: &str, epoch: &str, revision: u64) -> Value {
    json!({"event": "session.event", "session_id": session_id, "epoch": epoch,
           "revision": revision, "payload": null, "truncated": true})
}

/// Reads one feed into the queue. A subscription over its share of the queue, or a bridge that
/// changed under the feed, drops the feed (closing the bridge connection), waits for room, and
/// starts again from a fresh snapshot, sent as one `session.resync`: nothing is buffered beyond
/// the queue, and only this subscription is touched.
async fn follow(feeds: Arc<dyn SessionFeeds>, lane: Lane, mut feed: Box<dyn Feed>) {
    let session_id = lane.session_id.clone();
    let first = feed.position().clone();
    if let Some(snapshot) = &first.snapshot {
        let frame = resync_frame(&session_id, &first.epoch, first.revision, snapshot);
        if lane.tx.send(lane.control(frame)).await.is_err() {
            return;
        }
    }
    loop {
        let frame = match feed.next().await {
            Step::Event {
                epoch,
                revision,
                payload,
            } => {
                // Measured once; the size is the cost counted against the share.
                let (frame, cost) = sized(event_frame(&session_id, &epoch, revision, &payload));
                Some(if cost > MAX_EVENT_BYTES {
                    sized(truncated_frame(&session_id, &epoch, revision))
                } else {
                    (frame, cost)
                })
            }
            Step::Resync {
                epoch,
                revision,
                snapshot,
            } => Some(sized(resync_frame(
                &session_id,
                &epoch,
                revision,
                &snapshot,
            ))),
            Step::Reopen => None,
            Step::Ended => {
                let _ = lane.tx.send(lane.control(ended_frame(&session_id))).await;
                return;
            }
        };
        let behind = match frame.map(|(frame, cost)| lane.enqueue(frame, cost)) {
            Some(Queued::Yes) => false,
            Some(Queued::Closed) => return,
            Some(Queued::Behind) | None => true,
        };
        if behind {
            drop(feed);
            // Reopen only once the phone has taken this subscription's backlog: at most one
            // reopen per drain, however many events the bridge produces meanwhile.
            loop {
                let drained = lane.share.drained.notified();
                if lane.share.frames.load(Ordering::SeqCst) == 0 {
                    break;
                }
                drained.await;
            }
            let Ok(permit) = lane.tx.reserve().await else {
                return;
            };
            match feeds.open(&session_id, None).await {
                Ok(fresh) => {
                    let at = fresh.position().clone();
                    let snapshot = at.snapshot.unwrap_or(Value::Null);
                    let frame = resync_frame(&session_id, &at.epoch, at.revision, &snapshot);
                    permit.send(lane.control(frame));
                    feed = fresh;
                }
                Err(_) => {
                    permit.send(lane.control(ended_frame(&session_id)));
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use gentle_remote_protocol::PendingApproval;
    use gentle_remote_shell_client::compute_mac;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    const EPOCH: &str = "00112233445566aa";

    fn event(rev: u64) -> Value {
        json!({"type":"event","epoch":EPOCH,"rev":rev,"kind":"message","data":{"n":rev}})
    }

    /// A fake bridge for session `id` at `rev`, in a fresh private directory: the ADR-0018
    /// exchange, the two hellos, then `live` events. With `replay`, it then answers one replay
    /// command with the frames after the requested revision, up to `rev`. It closes at the end.
    fn fake_bridge(
        id: &str,
        rev: u64,
        live: Vec<u64>,
        replay: bool,
    ) -> (tempfile::TempDir, tokio::task::JoinHandle<()>) {
        fake_bridge_frames(id, rev, live.into_iter().map(event).collect(), replay)
    }

    /// `fake_bridge`, sending exactly these frames after the hellos.
    fn fake_bridge_frames(
        id: &str,
        rev: u64,
        live: Vec<Value>,
        replay: bool,
    ) -> (tempfile::TempDir, tokio::task::JoinHandle<()>) {
        fake_bridge_with(id, rev, json!({}), live, replay)
    }

    /// `fake_bridge_frames`, with these extra fields in both hellos.
    fn fake_bridge_with(
        id: &str,
        rev: u64,
        extra: Value,
        live: Vec<Value>,
        replay: bool,
    ) -> (tempfile::TempDir, tokio::task::JoinHandle<()>) {
        // Short, so the socket path fits sun_path.
        let dir = tempfile::Builder::new()
            .prefix("gs")
            .tempdir_in("/tmp")
            .unwrap();
        // The directory must be exactly 0700 to be read.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("s-fake.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let secret = [7u8; 32];
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.path().join("s-fake.secret"))
            .unwrap();
        std::io::Write::write_all(&mut file, &secret).unwrap();
        let id = id.to_owned();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut read = BufReader::new(read);
            let mut line = String::new();
            read.read_line(&mut line).await.unwrap();
            let init: Value = serde_json::from_str(&line).unwrap();
            let host_nonce = B64.decode(init["nonce"].as_str().unwrap()).unwrap();
            let mac = compute_mac(&secret, b"bridge", &host_nonce, &[9u8; 32], "s-fake.sock");
            let hello = |reply_to: Option<&str>| {
                // A bridge that can replay holds everything; one without replay holds nothing.
                let oldest = extra.get("oldest_rev").and_then(Value::as_u64);
                let mut frame = json!({"type":"hello","epoch":EPOCH,"rev":rev,
                    "oldest_rev":oldest.unwrap_or(if replay { 1 } else { rev + 1 }),
                    "sessionId":id,"working":true,"question_open":false,
                    "cwd":"/work/secret-project","title":"T"});
                for (key, value) in extra.as_object().unwrap() {
                    frame[key] = value.clone();
                }
                if let Some(reply_to) = reply_to {
                    frame["id"] = json!(reply_to);
                }
                format!("{frame}\n")
            };
            let proof = json!({"t":"auth.proof","v":1,"nonce":B64.encode([9u8; 32]),
                "mac":B64.encode(mac)});
            write
                .write_all(format!("{proof}\n").as_bytes())
                .await
                .unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap(); // the host's proof
            write.write_all(hello(None).as_bytes()).await.unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap();
            let command: Value = serde_json::from_str(&line).unwrap();
            write
                .write_all(hello(command["id"].as_str()).as_bytes())
                .await
                .unwrap();
            for frame in live {
                write
                    .write_all(format!("{frame}\n").as_bytes())
                    .await
                    .unwrap();
            }
            if replay {
                line.clear();
                read.read_line(&mut line).await.unwrap();
                let command: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(command["cmd"], "replay");
                let after = command["after"].as_u64().unwrap();
                let frames: Vec<Value> = (after + 1..=rev)
                    .map(|r| json!({"epoch":EPOCH,"rev":r,"kind":"message","data":{"n":r}}))
                    .collect();
                let answer = json!({"type":"replay","id":command["id"],"epoch":EPOCH,
                    "gap":false,"frames":frames});
                write
                    .write_all(format!("{answer}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        (dir, task)
    }

    fn since(epoch: &str, revision: u64) -> Option<Since> {
        Some(Since {
            epoch: epoch.into(),
            revision,
        })
    }

    async fn open(
        dir: &tempfile::TempDir,
        id: &str,
        since: Option<Since>,
    ) -> Result<Box<dyn Feed>, OpenError> {
        BridgeFeeds::in_dir(dir.path().to_owned())
            .open(id, since)
            .await
    }

    /// A feed the test drives step by step.
    struct Scripted {
        rx: mpsc::UnboundedReceiver<Step>,
        position: Position,
    }

    impl Feed for Scripted {
        fn position(&self) -> &Position {
            &self.position
        }

        fn next(&mut self) -> Pin<Box<dyn Future<Output = Step> + Send + '_>> {
            Box::pin(async move { self.rx.recv().await.unwrap_or(Step::Ended) })
        }
    }

    #[derive(Default)]
    struct ScriptedFeeds(std::sync::Mutex<BTreeMap<String, mpsc::UnboundedSender<Step>>>);

    impl ScriptedFeeds {
        fn push(&self, id: &str, n: u64) {
            let step = Step::Event {
                epoch: "e".into(),
                revision: n,
                payload: json!({"kind":"message","data":{"n":n}}),
            };
            let _ = self.0.lock().unwrap()[id].send(step);
        }
    }

    impl SessionFeeds for ScriptedFeeds {
        fn open(&self, id: &str, _since: Option<Since>) -> Opening<'_> {
            let (tx, rx) = mpsc::unbounded_channel();
            self.0.lock().unwrap().insert(id.into(), tx);
            let snapshot = json!({"working":false,"question_open":false});
            let position = Position {
                epoch: "e".into(),
                revision: 0,
                snapshot: Some(snapshot),
            };
            Box::pin(std::future::ready(Ok(
                Box::new(Scripted { rx, position }) as Box<dyn Feed>
            )))
        }
    }

    async fn settle() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_saturated_subscription_cannot_starve_another() {
        let feeds = Arc::new(ScriptedFeeds::default());
        let dynamic: Arc<dyn SessionFeeds> = feeds.clone();
        let mut subs = Subscriptions::default();
        let params = |id: &str| json!({"session_id": id});
        subs.subscribe(&dynamic, &params("a")).await;
        subs.subscribe(&dynamic, &params("b")).await;
        settle().await;
        // Both snapshots out; then A is saturated and kept full, and B has one event queued.
        for _ in 0..2 {
            subs.next_push().await;
        }
        for n in 1..SHARE_FRAMES as u64 {
            feeds.push("a", n);
        }
        feeds.push("b", 1);
        settle().await;
        let mut calls = 0;
        loop {
            calls += 1;
            let frame = subs.next_push().await;
            if frame["session_id"] == "b" {
                break;
            }
            feeds.push("a", 100 + calls);
            settle().await;
            assert!(calls <= 3, "B waited behind A for {calls} frames");
        }
    }

    #[tokio::test]
    async fn a_removed_subscriptions_backlog_never_crowds_out_a_live_one() {
        let feeds = Arc::new(ScriptedFeeds::default());
        let dynamic: Arc<dyn SessionFeeds> = feeds.clone();
        let mut subs = Subscriptions::default();
        let params = |id: &str| json!({"session_id": id});
        // "old" has a full backlog that nothing reads, and is then removed.
        subs.subscribe(&dynamic, &params("old")).await;
        for n in 1..SHARE_FRAMES as u64 {
            feeds.push("old", n);
        }
        settle().await;
        assert_eq!(
            subs.unsubscribe(&params("old")),
            json!({"result":{"unsubscribed":true}})
        );
        // Four live subscriptions each use their whole share: snapshot plus 62 events.
        for id in ["a", "b", "c", "d"] {
            let reply = subs.subscribe(&dynamic, &params(id)).await;
            assert_eq!(reply["result"]["subscribed"], true, "{reply}");
            for n in 1..SHARE_FRAMES as u64 {
                feeds.push(id, n);
            }
        }
        settle().await;
        let mut seen: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        while let Ok(frame) =
            tokio::time::timeout(std::time::Duration::from_millis(200), subs.next_push()).await
        {
            let counts = seen
                .entry(frame["session_id"].as_str().unwrap().to_owned())
                .or_default();
            match frame["event"].as_str().unwrap() {
                "session.resync" => counts.0 += 1,
                "session.event" => counts.1 += 1,
                other => panic!("unexpected {other}"),
            }
        }
        // Each got its snapshot once and every event: none was behind, none was reopened.
        let all = |id| (id, (1, SHARE_FRAMES - 1));
        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            ["a", "b", "c", "d"].map(|id| all(id.to_owned())).to_vec()
        );
    }

    #[tokio::test]
    async fn a_fresh_subscription_starts_with_a_snapshot_then_ordered_events_then_ends() {
        let (dir, bridge) = fake_bridge("live-1", 3, vec![4, 5], false);
        let mut feed = open(&dir, "live-1", None).await.unwrap();
        assert_eq!(
            *feed.position(),
            Position {
                epoch: EPOCH.into(),
                revision: 3,
                // An older bridge without the field: an empty list.
                snapshot: Some(json!({"working":true,"question_open":false,"approvals":[]})),
            }
        );
        for rev in [4, 5] {
            assert_eq!(
                feed.next().await,
                Step::Event {
                    epoch: EPOCH.into(),
                    revision: rev,
                    payload: json!({"kind":"message","data":{"n":rev}}),
                }
            );
        }
        assert_eq!(feed.next().await, Step::Ended);
        bridge.await.unwrap();
    }

    #[tokio::test]
    async fn a_bridge_that_changes_epoch_under_the_feed_reopens_it_and_a_foreign_error_ends_it() {
        let mut foreign = event(4);
        foreign["epoch"] = json!("ffffffffffffffff");
        let (dir, bridge) = fake_bridge_frames("live-1", 3, vec![event(4), foreign], false);
        let mut feed = open(&dir, "live-1", None).await.unwrap();
        assert!(matches!(feed.next().await, Step::Event { revision: 4, .. }));
        assert_eq!(feed.next().await, Step::Reopen);
        bridge.await.unwrap();
        // The client has failed: the feed does not go on.
        assert_eq!(feed.next().await, Step::Ended);
    }

    #[tokio::test]
    async fn a_matching_since_replays_from_that_revision_without_a_snapshot() {
        let (dir, bridge) = fake_bridge("live-1", 4, vec![], true);
        let mut feed = open(&dir, "live-1", since(EPOCH, 2)).await.unwrap();
        let position = feed.position().clone();
        assert_eq!((position.revision, position.snapshot), (4, None));
        for rev in [3, 4] {
            match feed.next().await {
                Step::Event { revision, .. } => assert_eq!(revision, rev),
                other => panic!("expected event {rev}, got {other:?}"),
            }
        }
        assert_eq!(feed.next().await, Step::Ended);
        bridge.await.unwrap();
    }

    fn event_step(rev: u64) -> Step {
        Step::Event {
            epoch: EPOCH.into(),
            revision: rev,
            payload: json!({"kind":"message","data":{"n":rev}}),
        }
    }

    #[tokio::test]
    async fn a_fresh_subscription_starts_with_the_held_history_after_a_resync_at_oldest_minus_one()
    {
        // The bridge holds revisions 3..=6.
        let (dir, bridge) = fake_bridge_with("live-1", 6, json!({"oldest_rev":3}), vec![], true);
        let mut feed = open(&dir, "live-1", None).await.unwrap();
        let position = feed.position().clone();
        assert_eq!(position.revision, 2);
        assert!(position.snapshot.is_some());
        for rev in 3..=6 {
            assert_eq!(feed.next().await, event_step(rev));
        }
        assert_eq!(feed.next().await, Step::Ended);
        bridge.await.unwrap();
    }

    #[tokio::test]
    async fn a_subscription_through_serve_pushes_the_resync_first_then_the_history_in_order() {
        let (dir, bridge) = fake_bridge_with("live-1", 6, json!({"oldest_rev":3}), vec![], true);
        let feeds: Arc<dyn SessionFeeds> = Arc::new(BridgeFeeds::in_dir(dir.path().to_owned()));
        let mut subs = Subscriptions::default();
        let reply = subs
            .subscribe(&feeds, &json!({"session_id":"live-1"}))
            .await;
        assert_eq!(reply["result"]["revision"], 2);
        let first = subs.next_push().await;
        assert_eq!(first["event"], "session.resync");
        assert_eq!(first["revision"], 2);
        for rev in 3..=6 {
            let frame = subs.next_push().await;
            assert_eq!(frame["event"], "session.event");
            assert_eq!(frame["revision"], rev);
        }
        bridge.await.unwrap();
    }

    #[tokio::test]
    async fn a_long_history_is_trimmed_to_the_newest_events_that_fit_the_share() {
        let rev = 500;
        let (dir, bridge) = fake_bridge_with("live-1", rev, json!({"oldest_rev":1}), vec![], true);
        let mut feed = open(&dir, "live-1", None).await.unwrap();
        let kept = BACKFILL_MAX_EVENTS.min(BACKFILL_SHARE_EVENTS);
        assert!(kept < SHARE_FRAMES as u64);
        assert_eq!(feed.position().revision, rev - kept);
        for r in rev - kept + 1..=rev {
            assert_eq!(feed.next().await, event_step(r));
        }
        assert_eq!(feed.next().await, Step::Ended);
        bridge.await.unwrap();
    }

    #[test]
    fn the_byte_cap_keeps_the_newest_frames_that_fit() {
        assert_eq!(newest_within(&[100, 100, 100], 250), 2);
        assert_eq!(newest_within(&[500, 10, 10], 250), 2);
        assert_eq!(newest_within(&[10, 10, 300], 250), 0);
        assert_eq!(newest_within(&[], 250), 0);
        assert_eq!(newest_within(&[100; 8], usize::MAX), 8);
    }

    #[tokio::test]
    async fn a_bridge_holding_nothing_is_unchanged() {
        // Nothing held (oldest = rev + 1): no replay is asked for, the position is the head.
        let (dir, bridge) = fake_bridge("live-1", 4, vec![5], false);
        let mut feed = open(&dir, "live-1", None).await.unwrap();
        assert_eq!(feed.position().revision, 4);
        assert!(feed.position().snapshot.is_some());
        assert_eq!(feed.next().await, event_step(5));
        drop(feed);
        bridge.await.unwrap();
    }

    #[tokio::test]
    async fn a_since_of_another_epoch_or_from_the_future_gets_a_snapshot_and_no_replay() {
        for stale in [since("ffffffffffffffff", 2), since(EPOCH, 99)] {
            let (dir, bridge) = fake_bridge("live-1", 4, vec![], false);
            let feed = open(&dir, "live-1", stale).await.unwrap();
            assert_eq!(feed.position().epoch, EPOCH);
            assert!(feed.position().snapshot.is_some());
            drop(feed);
            bridge.await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_unknown_session_is_not_found_and_no_feeds_finds_nothing() {
        let (dir, _bridge) = fake_bridge("live-1", 1, vec![], false);
        assert!(matches!(
            open(&dir, "other", None).await,
            Err(OpenError::NotFound)
        ));
        assert!(matches!(
            NoFeeds.open("live-1", None).await,
            Err(OpenError::NotFound)
        ));
    }

    #[test]
    fn the_snapshot_carries_the_two_flags_and_no_path_or_title() {
        assert_eq!(
            snapshot_dto(&hello_with(vec![])),
            json!({"working":false,"question_open":true,"approvals":[]})
        );
    }

    fn hello_with(approvals: Vec<PendingApproval>) -> Hello {
        Hello {
            id: None,
            epoch: EPOCH.into(),
            rev: 1,
            oldest_rev: 1,
            session_id: "s".into(),
            working: false,
            question_open: true,
            cwd: Some("/work/secret-project".into()),
            title: Some("T".into()),
            last_activity_ms: Some(5),
            approvals,
        }
    }

    #[test]
    fn the_snapshot_forwards_pending_approvals_with_their_revision_and_exact_data() {
        let data = json!({"request_id":"r1","type":"tool","digest":"ab"});
        let hello = hello_with(vec![PendingApproval {
            revision: 4,
            data: data.clone(),
        }]);
        assert_eq!(
            snapshot_dto(&hello),
            json!({"working":false,"question_open":true,
                   "approvals":[{"revision":4,"data":data}]})
        );
    }

    #[test]
    fn an_approval_over_its_size_bound_is_left_out_of_the_snapshot_and_the_rest_stay_in_frame() {
        let big = PendingApproval {
            revision: 1,
            data: json!({"message":"x".repeat(MAX_APPROVAL_BYTES)}),
        };
        let small = PendingApproval {
            revision: 2,
            data: json!({"request_id":"ok"}),
        };
        let snapshot = snapshot_dto(&hello_with(vec![big, small]));
        assert_eq!(
            snapshot["approvals"],
            json!([{"revision":2,"data":{"request_id":"ok"}}])
        );
        // Sixteen at the bound plus the flags fit well inside one 1 MiB frame.
        let full = (0..16)
            .map(|i| PendingApproval {
                revision: i,
                data: json!({"m":"y".repeat(MAX_APPROVAL_BYTES - 64)}),
            })
            .collect();
        let snapshot = snapshot_dto(&hello_with(full));
        assert_eq!(snapshot["approvals"].as_array().unwrap().len(), 16);
        assert!(snapshot.to_string().len() < 1024 * 1024 / 2);
    }

    #[tokio::test]
    async fn a_fake_bridge_with_a_pending_approval_gives_a_snapshot_that_carries_it() {
        let offer = json!({"revision":2,"data":{"request_id":"r1","type":"tool","digest":"ab"}});
        let (dir, bridge) =
            fake_bridge_with("live-1", 3, json!({"approvals":[offer]}), vec![], false);
        let feed = open(&dir, "live-1", None).await.unwrap();
        assert_eq!(
            feed.position().snapshot,
            Some(json!({"working":true,"question_open":false,"approvals":[offer]}))
        );
        drop(feed);
        bridge.await.unwrap();
    }

    #[test]
    fn the_pushed_frames_have_exactly_the_documented_fields() {
        assert_eq!(
            event_frame("s", "e", 7, &json!({"kind":"agent","data":{}})),
            json!({"event":"session.event","session_id":"s","epoch":"e","revision":7,
                   "payload":{"kind":"agent","data":{}}})
        );
        assert_eq!(
            resync_frame(
                "s",
                "e",
                9,
                &json!({"working":true,"question_open":false,"approvals":[]})
            ),
            json!({"event":"session.resync","session_id":"s","epoch":"e","revision":9,
                   "snapshot":{"working":true,"question_open":false,"approvals":[]}})
        );
        assert_eq!(
            ended_frame("s"),
            json!({"event":"session.ended","session_id":"s"})
        );
    }
}
