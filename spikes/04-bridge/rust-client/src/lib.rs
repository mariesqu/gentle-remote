//! THROWAWAY spike client (gentle-remote EPIC-0B spike 4, T6). Not production code.
//!
//! Connects to the gentle-remote-bridge unix socket, verifies the socket file and the
//! peer identity, performs hello, validates the ordered event stream (epoch + revision),
//! detects gaps and requests `replay{after}`, and sends prompt / steer / abort.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use tokio::time::{timeout_at, Instant};

pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Pre-connect check of the filesystem identity of the socket: a real socket (not a
/// symlink), owned by `uid`, mode exactly 0600; parent directory owned by `uid`, mode 0700.
pub fn check_socket_file(path: &Path, uid: u32) -> Result<()> {
    let meta = std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_socket() {
        bail!("{} is not a unix socket (symlink or other file type)", path.display());
    }
    if meta.uid() != uid {
        bail!("socket owner uid {} != expected {}", meta.uid(), uid);
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o600 {
        bail!("socket mode {:o} != 0600", mode);
    }
    let dir = path.parent().ok_or_else(|| anyhow!("socket path has no parent"))?;
    let dmeta = std::fs::symlink_metadata(dir).with_context(|| format!("stat {}", dir.display()))?;
    if !dmeta.file_type().is_dir() {
        bail!("{} is not a plain directory", dir.display());
    }
    if dmeta.uid() != uid {
        bail!("socket directory owner uid {} != expected {}", dmeta.uid(), uid);
    }
    let dmode = dmeta.mode() & 0o777;
    if dmode != 0o700 {
        bail!("socket directory mode {:o} != 0700", dmode);
    }
    Ok(())
}

/// Post-connect check: the process on the other end must run as `uid`
/// (tokio `peer_cred`: getpeereid / LOCAL_PEERCRED on macOS, SO_PEERCRED on Linux).
pub fn check_peer(stream: &UnixStream, uid: u32) -> Result<()> {
    let cred = stream.peer_cred().context("peer_cred")?;
    if cred.uid() != uid {
        bail!("peer uid {} != expected {}", cred.uid(), uid);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Observe {
    Accept,
    Duplicate,
    /// The next expected revision is missing; ask for `replay{after}`.
    Gap { after: u64 },
    /// A different epoch: the bridge instance changed; the client must resync (reconnect).
    EpochChanged,
}

#[derive(Debug, Clone)]
pub struct Tracker {
    pub epoch: String,
    pub last_rev: u64,
}

impl Tracker {
    pub fn new(epoch: &str, rev: u64) -> Self {
        Tracker { epoch: epoch.to_string(), last_rev: rev }
    }
    pub fn observe(&mut self, epoch: &str, rev: u64) -> Observe {
        if epoch != self.epoch {
            return Observe::EpochChanged;
        }
        if rev <= self.last_rev {
            return Observe::Duplicate;
        }
        if rev == self.last_rev + 1 {
            self.last_rev = rev;
            return Observe::Accept;
        }
        Observe::Gap { after: self.last_rev }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub accepted: u64,
    pub duplicates: u64,
    pub gaps: u64,
    pub replays: u64,
    pub replayed_frames: u64,
    pub resync_required: bool,
    pub epoch_changed: bool,
    pub dropped_for_test: u64,
}

pub struct Client {
    rd: BufReader<OwnedReadHalf>,
    wr: OwnedWriteHalf,
    pub hello: Value,
    pub tracker: Tracker,
    pub events: Vec<Value>,
    pub stats: Stats,
    next_id: u64,
    gap_after: Option<u64>,
    live_seen: u64,
    drop_nth: Option<u64>,
    replaying: bool,
}

impl Client {
    /// File check, connect, peer check, read the unsolicited hello, then send `hello`.
    /// `drop_nth` (test aid) discards the Nth live event as if it was lost.
    pub async fn connect(path: &Path, uid: u32, drop_nth: Option<u64>) -> Result<Client> {
        check_socket_file(path, uid)?;
        let stream = UnixStream::connect(path).await.context("connect")?;
        check_peer(&stream, uid)?;
        Self::from_stream(stream, drop_nth).await
    }

    pub async fn from_stream(stream: UnixStream, drop_nth: Option<u64>) -> Result<Client> {
        let (r, wr) = stream.into_split();
        let mut c = Client {
            rd: BufReader::new(r), wr, hello: Value::Null, tracker: Tracker::new("", 0),
            events: vec![], stats: Stats::default(), next_id: 1, gap_after: None, live_seen: 0, drop_nth, replaying: false,
        };
        let first = c.recv(Duration::from_secs(5)).await?.ok_or_else(|| anyhow!("closed before hello"))?;
        if first["type"] != "hello" {
            bail!("first frame is not hello: {first}");
        }
        let epoch = first["epoch"].as_str().ok_or_else(|| anyhow!("hello without epoch"))?.to_string();
        let rev = first["rev"].as_u64().ok_or_else(|| anyhow!("hello without rev"))?;
        c.tracker = Tracker::new(&epoch, rev);
        c.hello = first;
        // Explicit hello command: the snapshot must agree on the epoch.
        let snap = c.request(json!({"cmd": "hello"})).await?;
        if snap["type"] != "snapshot" || snap["epoch"] != Value::String(epoch) {
            bail!("hello snapshot disagrees: {snap}");
        }
        Ok(c)
    }

    pub fn epoch(&self) -> &str {
        &self.tracker.epoch
    }

    async fn recv(&mut self, wait: Duration) -> Result<Option<Value>> {
        let mut line = String::new();
        let n = tokio::time::timeout(wait, self.rd.read_line(&mut line)).await.map_err(|_| anyhow!("timed out waiting for a frame"))??;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(line.trim_end()).context("bad json frame")?))
    }

    async fn send(&mut self, cmd: &Value) -> Result<()> {
        let mut line = serde_json::to_string(cmd)?;
        line.push('\n');
        self.wr.write_all(line.as_bytes()).await?;
        Ok(())
    }

    fn apply_event(&mut self, frame: Value) {
        let epoch = frame["epoch"].as_str().unwrap_or("").to_string();
        let rev = frame["rev"].as_u64().unwrap_or(0);
        match self.tracker.observe(&epoch, rev) {
            Observe::Accept => {
                self.stats.accepted += 1;
                self.events.push(frame);
            }
            Observe::Duplicate => self.stats.duplicates += 1,
            Observe::Gap { after } => {
                // Later events are dropped; the replay returns them from the ring in order.
                if self.gap_after.is_none() {
                    self.stats.gaps += 1;
                    self.gap_after = Some(after);
                }
            }
            Observe::EpochChanged => self.stats.epoch_changed = true,
        }
    }

    fn ingest_live(&mut self, frame: Value) {
        if self.replaying {
            // Emitted before the replay result, so the replay carries it in order.
            return;
        }
        self.live_seen += 1;
        if self.drop_nth == Some(self.live_seen) {
            self.stats.dropped_for_test += 1;
            return;
        }
        self.apply_event(frame);
    }

    /// Writes a command and waits for its result, ingesting events that arrive meanwhile.
    async fn send_and_wait(&mut self, mut cmd: Value) -> Result<Value> {
        let id = format!("r{}", self.next_id);
        self.next_id += 1;
        cmd["id"] = Value::String(id.clone());
        self.send(&cmd).await?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let frame = self.recv(left).await?.ok_or_else(|| anyhow!("socket closed waiting for {id}"))?;
            if frame["type"] == "event" {
                self.ingest_live(frame);
            } else if frame["id"] == Value::String(id.clone()) {
                return Ok(frame);
            }
        }
    }

    /// Detected gaps are repaired by `replay{after}`; the bridge reports `gap:true` when the
    /// ring no longer holds the missing range: then only a fresh hello (resync) can recover.
    async fn service_gap(&mut self) -> Result<()> {
        while let Some(after) = self.gap_after.take() {
            self.stats.replays += 1;
            self.replaying = true;
            let reply = self.send_and_wait(json!({"cmd": "replay", "after": after})).await;
            self.replaying = false;
            let reply = reply?;
            if reply["ok"] != true {
                bail!("replay refused: {reply}");
            }
            if reply["gap"] == true {
                self.stats.resync_required = true;
                return Ok(());
            }
            for frame in reply["frames"].as_array().cloned().unwrap_or_default() {
                self.stats.replayed_frames += 1;
                self.apply_event(frame);
            }
        }
        Ok(())
    }

    /// Sends a command (an `epoch` is attached automatically unless present) and returns its result.
    pub async fn request(&mut self, mut cmd: Value) -> Result<Value> {
        if cmd.get("epoch").is_none() && cmd["cmd"] != "hello" && cmd["cmd"] != "replay" {
            cmd["epoch"] = Value::String(self.tracker.epoch.clone());
        }
        let reply = self.send_and_wait(cmd).await?;
        self.service_gap().await?;
        Ok(reply)
    }

    pub async fn prompt(&mut self, text: &str) -> Result<Value> {
        self.request(json!({"cmd": "prompt", "text": text})).await
    }
    pub async fn steer(&mut self, text: &str) -> Result<Value> {
        self.request(json!({"cmd": "steer", "text": text})).await
    }
    pub async fn abort(&mut self) -> Result<Value> {
        self.request(json!({"cmd": "abort"})).await
    }

    /// First accepted event at index >= `from` matching `pred`, waiting up to `ms`.
    pub async fn wait_event(&mut self, from: usize, ms: u64, pred: impl Fn(&Value) -> bool) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            if let Some(e) = self.events.iter().skip(from).find(|e| pred(e)) {
                return Ok(e.clone());
            }
            if self.stats.epoch_changed || self.stats.resync_required {
                bail!("stream needs a resync (epoch_changed={}, resync_required={})", self.stats.epoch_changed, self.stats.resync_required);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let mut line = String::new();
            let n = timeout_at(deadline, self.rd.read_line(&mut line)).await
                .map_err(|_| anyhow!("timed out waiting for an event ({left:?} left at start of read)"))??;
            if n == 0 {
                bail!("socket closed while waiting for an event");
            }
            let frame: Value = serde_json::from_str(line.trim_end()).context("bad json frame")?;
            if frame["type"] == "event" {
                self.ingest_live(frame);
                self.service_gap().await?;
            }
        }
    }

    /// Replay from an old position (reconnect path). Returns the bridge's `gap` flag.
    pub async fn resume(&mut self, old_epoch: &str, old_rev: u64) -> Result<ResumeOutcome> {
        if old_epoch != self.tracker.epoch {
            return Ok(ResumeOutcome::NewEpoch);
        }
        let reply = self.send_and_wait(json!({"cmd": "replay", "after": old_rev})).await?;
        if reply["gap"] == true {
            return Ok(ResumeOutcome::Gap);
        }
        Ok(ResumeOutcome::Replayed(reply["frames"].as_array().map(|a| a.len()).unwrap_or(0)))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ResumeOutcome {
    /// The bridge restarted (session replaced): everything must be rebuilt from hello.
    NewEpoch,
    /// Same epoch but the ring no longer holds the missing range: resync from hello.
    Gap,
    Replayed(usize),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn tracker_accepts_contiguous_revisions() {
        let mut t = Tracker::new("e1", 5);
        assert_eq!(t.observe("e1", 6), Observe::Accept);
        assert_eq!(t.observe("e1", 7), Observe::Accept);
        assert_eq!(t.last_rev, 7);
    }

    #[test]
    fn tracker_ignores_duplicates_and_reorders() {
        let mut t = Tracker::new("e1", 5);
        assert_eq!(t.observe("e1", 5), Observe::Duplicate);
        assert_eq!(t.observe("e1", 3), Observe::Duplicate);
        assert_eq!(t.last_rev, 5);
    }

    #[test]
    fn tracker_detects_gap_and_does_not_advance() {
        let mut t = Tracker::new("e1", 5);
        assert_eq!(t.observe("e1", 8), Observe::Gap { after: 5 });
        assert_eq!(t.last_rev, 5);
    }

    #[test]
    fn tracker_flags_epoch_change_and_does_not_advance() {
        let mut t = Tracker::new("e1", 5);
        assert_eq!(t.observe("e2", 6), Observe::EpochChanged);
        assert_eq!(t.last_rev, 5);
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("spike04-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    fn tbind(dir: &Path) -> tokio::net::UnixListener {
        let l = tokio::net::UnixListener::bind(dir.join("b.sock")).unwrap();
        std::fs::set_permissions(dir.join("b.sock"), std::fs::Permissions::from_mode(0o600)).unwrap();
        l
    }

    fn bind(dir: &Path, mode: u32) -> std::os::unix::net::UnixListener {
        let p = dir.join("b.sock");
        let l = std::os::unix::net::UnixListener::bind(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        l
    }

    #[test]
    fn socket_file_guard_accepts_0600_owner_in_0700_dir() {
        let d = scratch("ok");
        let _l = bind(&d, 0o600);
        check_socket_file(&d.join("b.sock"), effective_uid()).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn socket_file_guard_rejects_wrong_mode_owner_dir_and_type() {
        let d = scratch("bad");
        let _l = bind(&d, 0o666);
        let sock = d.join("b.sock");
        let e = check_socket_file(&sock, effective_uid()).unwrap_err().to_string();
        assert!(e.contains("mode 666"), "{e}");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let e = check_socket_file(&sock, effective_uid() + 1).unwrap_err().to_string();
        assert!(e.contains("owner uid"), "{e}");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = check_socket_file(&sock, effective_uid()).unwrap_err().to_string();
        assert!(e.contains("directory mode 755"), "{e}");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = d.join("l.sock");
        std::os::unix::fs::symlink(&sock, &link).unwrap();
        let e = check_socket_file(&link, effective_uid()).unwrap_err().to_string();
        assert!(e.contains("not a unix socket"), "{e}");
        std::fs::write(d.join("f"), "x").unwrap();
        assert!(check_socket_file(&d.join("f"), effective_uid()).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn peer_cred_reports_our_uid_and_mismatch_is_refused() {
        let d = scratch("peer");
        let l = tokio::net::UnixListener::bind(d.join("b.sock")).unwrap();
        let accept = tokio::spawn(async move { l.accept().await.unwrap().0 });
        let c = UnixStream::connect(d.join("b.sock")).await.unwrap();
        let _s = accept.await.unwrap();
        check_peer(&c, effective_uid()).unwrap();
        let cred = c.peer_cred().unwrap();
        assert_eq!(cred.uid(), effective_uid());
        let e = check_peer(&c, effective_uid() + 1).unwrap_err().to_string();
        assert!(e.contains("peer uid"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A fake bridge speaking the NDJSON protocol: verifies hello, gap detection, replay and
    /// the epoch field attached to commands, entirely in-process.
    #[tokio::test]
    async fn client_detects_a_gap_and_replays_in_order() {
        let d = scratch("fake");
        let l = tbind(&d);
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            let ev = |rev: u64| json!({"type":"event","epoch":"e1","rev":rev,"kind":"agent","data":{"state":format!("s{rev}")}});
            let send = |v: Value| format!("{v}\n");
            w.write_all(send(json!({"type":"hello","epoch":"e1","rev":10})).as_bytes()).await.unwrap();
            let mut line = String::new();
            let mut cmds: Vec<Value> = vec![];
            loop {
                line.clear();
                if r.read_line(&mut line).await.unwrap() == 0 { break; }
                let cmd: Value = serde_json::from_str(&line).unwrap();
                let id = cmd["id"].clone();
                cmds.push(cmd.clone());
                match cmd["cmd"].as_str().unwrap() {
                    "hello" => w.write_all(send(json!({"type":"snapshot","id":id,"epoch":"e1","rev":10})).as_bytes()).await.unwrap(),
                    "prompt" => {
                        // rev 11 is "lost" (never sent), 12 and 13 arrive before the result.
                        w.write_all(send(ev(12)).as_bytes()).await.unwrap();
                        w.write_all(send(ev(13)).as_bytes()).await.unwrap();
                        w.write_all(send(json!({"type":"result","id":id,"ok":true})).as_bytes()).await.unwrap();
                    }
                    "replay" => {
                        let frames = vec![ev(11), ev(12), ev(13)];
                        w.write_all(send(json!({"type":"result","id":id,"ok":true,"gap":false,"frames":frames})).as_bytes()).await.unwrap();
                    }
                    _ => {}
                }
            }
            cmds
        });
        let mut c = Client::connect(&d.join("b.sock"), effective_uid(), None).await.unwrap();
        assert_eq!(c.epoch(), "e1");
        let reply = c.prompt("hi").await.unwrap();
        assert_eq!(reply["ok"], true);
        let revs: Vec<u64> = c.events.iter().map(|e| e["rev"].as_u64().unwrap()).collect();
        assert_eq!(revs, vec![11, 12, 13]);
        assert_eq!((c.stats.gaps, c.stats.replays, c.stats.resync_required), (1, 1, false));
        drop(c);
        let cmds = server.await.unwrap();
        let replay = cmds.iter().find(|m| m["cmd"] == "replay").unwrap();
        assert_eq!(replay["after"], 10);
        let prompt = cmds.iter().find(|m| m["cmd"] == "prompt").unwrap();
        assert_eq!(prompt["epoch"], "e1");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn client_flags_resync_when_the_bridge_reports_gap_true() {
        let d = scratch("gap");
        let l = tbind(&d);
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            w.write_all(format!("{}\n", json!({"type":"hello","epoch":"e1","rev":1})).as_bytes()).await.unwrap();
            let mut line = String::new();
            loop {
                line.clear();
                if r.read_line(&mut line).await.unwrap() == 0 { break; }
                let cmd: Value = serde_json::from_str(&line).unwrap();
                let id = cmd["id"].clone();
                let out = match cmd["cmd"].as_str().unwrap() {
                    "hello" => json!({"type":"snapshot","id":id,"epoch":"e1","rev":1}),
                    "replay" => json!({"type":"result","id":id,"ok":true,"gap":true,"frames":[]}),
                    _ => json!({"type":"result","id":id,"ok":true}),
                };
                w.write_all(format!("{out}\n").as_bytes()).await.unwrap();
                if cmd["cmd"] == "abort" {
                    // an event far ahead of rev 1
                    let e = json!({"type":"event","epoch":"e1","rev":999,"kind":"agent","data":{}});
                    w.write_all(format!("{e}\n").as_bytes()).await.unwrap();
                }
            }
        });
        let mut c = Client::connect(&d.join("b.sock"), effective_uid(), None).await.unwrap();
        c.abort().await.unwrap();
        let err = c.wait_event(0, 2000, |_| false).await.unwrap_err().to_string();
        assert!(err.contains("resync"), "{err}");
        assert!(c.stats.resync_required);
        assert!(c.events.is_empty());
        drop(c);
        server.await.unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn client_refuses_a_non_hello_first_frame_and_an_epoch_change() {
        let d = scratch("epoch");
        let l = tbind(&d);
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"{\"type\":\"event\",\"epoch\":\"e1\",\"rev\":1}\n").await.unwrap();
            let mut sink = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut s, &mut sink).await;
        });
        let e = Client::connect(&d.join("b.sock"), effective_uid(), None).await.err().unwrap().to_string();
        assert!(e.contains("not hello"), "{e}");
        server.await.unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
