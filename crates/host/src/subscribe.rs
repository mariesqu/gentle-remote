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
use std::{future::Future, path::PathBuf, pin::Pin};

use gentle_remote_protocol::Hello;
use gentle_remote_shell_client::{
    Client, Error, Item, Limits, current_uid, open_session, session_socket_dir,
};
use serde_json::{Value, json};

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
            let position = Position {
                epoch: hello.epoch.clone(),
                revision: hello.rev,
                snapshot: replay.is_none().then(|| snapshot_dto(&hello)),
            };
            Ok(Box::new(BridgeFeed { client, position }) as Box<dyn Feed>)
        })
    }
}

struct BridgeFeed {
    client: Client,
    position: Position,
}

impl Feed for BridgeFeed {
    fn position(&self) -> &Position {
        &self.position
    }

    fn next(&mut self) -> Pin<Box<dyn Future<Output = Step> + Send + '_>> {
        Box::pin(async move {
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

/// The snapshot a phone rebuilds from: the two flags of the bridge's hello and nothing else.
pub fn snapshot_dto(hello: &Hello) -> Value {
    json!({"working": hello.working, "question_open": hello.question_open})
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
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
                let mut frame = json!({"type":"hello","epoch":EPOCH,"rev":rev,"oldest_rev":1,
                    "sessionId":id,"working":true,"question_open":false,
                    "cwd":"/work/secret-project","title":"T"});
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
            for r in live {
                write
                    .write_all(format!("{}\n", event(r)).as_bytes())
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

    #[tokio::test]
    async fn a_fresh_subscription_starts_with_a_snapshot_then_ordered_events_then_ends() {
        let (dir, bridge) = fake_bridge("live-1", 3, vec![4, 5], false);
        let mut feed = open(&dir, "live-1", None).await.unwrap();
        assert_eq!(
            *feed.position(),
            Position {
                epoch: EPOCH.into(),
                revision: 3,
                snapshot: Some(json!({"working":true,"question_open":false})),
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
        let hello = Hello {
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
        };
        assert_eq!(
            snapshot_dto(&hello),
            json!({"working":false,"question_open":true})
        );
    }

    #[test]
    fn the_pushed_frames_have_exactly_the_documented_fields() {
        assert_eq!(
            event_frame("s", "e", 7, &json!({"kind":"agent","data":{}})),
            json!({"event":"session.event","session_id":"s","epoch":"e","revision":7,
                   "payload":{"kind":"agent","data":{}}})
        );
        assert_eq!(
            resync_frame("s", "e", 9, &json!({"working":true,"question_open":false})),
            json!({"event":"session.resync","session_id":"s","epoch":"e","revision":9,
                   "snapshot":{"working":true,"question_open":false}})
        );
        assert_eq!(
            ended_frame("s"),
            json!({"event":"session.ended","session_id":"s"})
        );
    }
}
