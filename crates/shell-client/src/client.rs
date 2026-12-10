use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gentle_remote_protocol::{
    Command, Event, Frame, Hello, MAX_LINE_BYTES, PermissionRespondRequest, PermissionStatus,
    Replay,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::{Instant, timeout, timeout_at};

use crate::Error;
use crate::auth;
use crate::guard::{
    check_peer, check_socket_file, current_uid, read_secret_file, secret_and_channel,
};

#[derive(Debug, Clone)]
pub struct Config {
    /// The uid the socket file and the peer process must have. Defaults to this process's uid.
    pub expected_uid: u32,
    /// Longest accepted line. A longer one fails the client before it is buffered whole.
    pub max_line_bytes: usize,
    /// One budget for the whole handshake: connect, the greeting and the explicit hello together.
    pub handshake_timeout: Duration,
    /// One budget for the ADR-0018 auth exchange, counted from the connect and ending with the
    /// host's proof: exactly 2,000 ms by default, one attempt, and a timeout closes the
    /// connection.
    pub auth_timeout: Duration,
    /// Budget for a replay or resync answer, counted from the moment the request is issued.
    pub request_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            expected_uid: current_uid(),
            max_line_bytes: MAX_LINE_BYTES,
            handshake_timeout: Duration::from_secs(5),
            auth_timeout: Duration::from_millis(2_000),
            request_timeout: Duration::from_secs(10),
        }
    }
}

/// One element of the followed stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// The next event: revision `last_rev + 1` of the current epoch.
    Event(Event),
    /// Events were lost and the bridge no longer holds them. Rebuild state from this snapshot;
    /// the stream continues from `hello.rev`.
    Resync(Hello),
}

/// Newline-framed JSON over the socket with a hard cap on the line length.
struct Wire {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    /// Bytes of a line not yet terminated. Kept across calls so `read_frame` is cancel safe.
    partial: Vec<u8>,
    /// Bytes of commands queued but not yet written. Kept across calls so `flush` is cancel safe.
    outbox: Vec<u8>,
    max_line: usize,
    next_id: u64,
}

impl Wire {
    async fn read_line(&mut self) -> Result<Option<Vec<u8>>, Error> {
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                return if self.partial.is_empty() {
                    Ok(None)
                } else {
                    Err(Error::Protocol(
                        "connection closed in the middle of a frame".into(),
                    ))
                };
            }
            let (take, found) = match available.iter().position(|&b| b == b'\n') {
                Some(i) => (i, true),
                None => (available.len(), false),
            };
            if self.partial.len() + take > self.max_line {
                return Err(Error::LineTooLong {
                    limit: self.max_line,
                });
            }
            self.partial.extend_from_slice(&available[..take]);
            self.reader.consume(take + usize::from(found));
            if found {
                return Ok(Some(std::mem::take(&mut self.partial)));
            }
        }
    }

    /// Cancel safe: a dropped call leaves any partial line in `partial`.
    async fn read_frame(&mut self) -> Result<Option<Frame>, Error> {
        match self.read_line().await? {
            None => Ok(None),
            // The serde message names the offending field, never the content.
            Some(line) => serde_json::from_slice(&line)
                .map(Some)
                .map_err(|e| Error::Protocol(format!("bad frame: {e}"))),
        }
    }

    /// Queues a command and returns its request id. Nothing is written until `flush`.
    fn queue(&mut self, build: impl FnOnce(String) -> Command) -> Result<String, Error> {
        let id = format!("r{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        let mut line =
            serde_json::to_vec(&build(id.clone())).map_err(|e| Error::Protocol(e.to_string()))?;
        line.push(b'\n');
        self.outbox.extend_from_slice(&line);
        Ok(id)
    }

    /// Writes the queued commands. Cancel safe: every completed partial write is removed from the
    /// outbox before the next await, so a dropped call never repeats or loses bytes.
    async fn flush(&mut self) -> Result<(), Error> {
        while !self.outbox.is_empty() {
            let written = self.writer.write(&self.outbox).await?;
            if written == 0 {
                return Err(Error::Io(std::io::ErrorKind::WriteZero.into()));
            }
            self.outbox.drain(..written);
        }
        Ok(())
    }

    /// Handshake only: sends a command and waits for its answer. Live frames that arrive meanwhile
    /// are checked for the epoch and dropped: the answer (a fresh hello) covers them, because the
    /// bridge writes in order on this connection. Not cancel safe; the caller bounds it with one
    /// timeout and abandons the connection on any failure.
    async fn request(
        &mut self,
        epoch: &str,
        what: &'static str,
        build: impl FnOnce(String) -> Command,
    ) -> Result<Frame, Error> {
        let id = self.queue(build)?;
        self.flush().await?;
        loop {
            match self.read_frame().await?.ok_or(Error::Closed(what))? {
                Frame::Event(e) => check_epoch(epoch, &e.epoch)?,
                Frame::Gap(g) => check_epoch(epoch, &g.epoch)?,
                Frame::Hello(h) if h.id.as_deref() == Some(id.as_str()) => {
                    return Ok(Frame::Hello(h));
                }
                Frame::Error(e) if e.id.is_none() || e.id.as_deref() == Some(id.as_str()) => {
                    return Err(Error::Server {
                        code: e.code,
                        message: e.message,
                    });
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "unexpected {} frame while waiting for {what}",
                        frame_name(&other)
                    )));
                }
            }
        }
    }
}

/// Test-only seam for the ADR-0018 auth budget's origin (review R3-001): a delay injected
/// between the budget's start and the connect, standing in for time the real connect
/// consumes. Production never sets it; only the unit test in [`mod auth_budget`] does.
#[cfg(test)]
mod test_seam {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// The delay before the connect, in milliseconds; 0 means none.
    pub(super) static CONNECT_DELAY_MS: AtomicU64 = AtomicU64::new(0);

    /// Sleeps the injected delay, if any.
    pub(super) async fn delay_before_connect() {
        let ms = CONNECT_DELAY_MS.load(Ordering::Relaxed);
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }
}

/// `now + after`, or a point about 30 years away when the sum would overflow (a huge configured timeout means "no practical limit", never a panic).
fn deadline_after(after: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(after)
        .unwrap_or_else(|| now + Duration::from_secs(86400 * 365 * 30))
}

fn frame_name(frame: &Frame) -> &'static str {
    match frame {
        Frame::Hello(_) => "hello",
        Frame::Event(_) => "event",
        Frame::Replay(_) => "replay",
        Frame::Gap(_) => "gap",
        Frame::Error(_) => "error",
        Frame::PermissionResult(_) => "permission_result",
    }
}

fn check_epoch(expected: &str, got: &str) -> Result<(), Error> {
    if expected == got {
        Ok(())
    } else {
        Err(Error::EpochChanged {
            expected: expected.into(),
            got: got.into(),
        })
    }
}

fn validate_hello(h: &Hello) -> Result<(), Error> {
    if h.oldest_rev == 0 || h.oldest_rev > h.rev.saturating_add(1) {
        return Err(Error::Protocol(format!(
            "hello has an impossible oldest_rev {} for rev {}",
            h.oldest_rev, h.rev
        )));
    }
    Ok(())
}

/// What the client is waiting for after it issued a request.
enum Wanted {
    /// `replay{after, epoch}`; the answer must reach `needed_rev`.
    Replay { after: u64, needed_rev: u64 },
    /// A fresh hello, after the bridge no longer held the missing range.
    Resync,
}

/// A request in flight. It lives in the client, not on the stack of `next()`, so a cancelled
/// `next()` resumes waiting for the same answer instead of losing it.
struct Pending {
    id: String,
    what: &'static str,
    deadline: Instant,
    wanted: Wanted,
}

/// A validated, ordered follower of one session's event stream.
pub struct Client {
    wire: Wire,
    request_timeout: Duration,
    hello: Hello,
    last_rev: u64,
    queue: VecDeque<Item>,
    pending: Option<Pending>,
    failed: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("epoch", &self.hello.epoch)
            .field("last_rev", &self.last_rev)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

/// Outcome of one `advance`.
enum Flow {
    Progress,
    Eof,
}

impl Client {
    /// Checks the socket file, connects, checks the peer uid, and performs the hello exchange.
    /// `config.handshake_timeout` bounds all of it together.
    pub async fn connect(path: &Path, config: Config) -> Result<Client, Error> {
        check_socket_file(path, config.expected_uid)?;
        // One budget for everything, but the error says which stage used it up.
        let connected = AtomicBool::new(false);
        timeout(
            config.handshake_timeout,
            Self::handshake(path, &config, &connected),
        )
        .await
        .map_err(|_| {
            Error::Timeout(if connected.load(Ordering::Relaxed) {
                "hello"
            } else {
                "connect"
            })
        })?
    }

    async fn handshake(
        path: &Path,
        config: &Config,
        connected: &AtomicBool,
    ) -> Result<Client, Error> {
        // ADR-0018: the secret is read before the connect, as strictly as the socket is checked.
        let (secret_path, channel) = secret_and_channel(path)?;
        let secret = read_secret_file(&secret_path, config.expected_uid)?;
        // ADR-0018: the auth budget runs from the instant just before the connect, so the
        // connect time counts against it; `handshake_timeout` stays the connect bound.
        let auth_deadline = deadline_after(config.auth_timeout);
        // R3-001: only the unit test sets this; the delay stands in for time the connect
        // itself consumes, after the budget has already started.
        #[cfg(test)]
        test_seam::delay_before_connect().await;
        let stream = UnixStream::connect(path).await?;
        check_peer(&stream, config.expected_uid)?;
        connected.store(true, Ordering::Relaxed);
        let (reader, writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut writer = writer;
        // The ADR-0018 exchange: connect through the host proof, one attempt, one budget. The
        // deadline also goes into the exchange itself (a buffered proof at the deadline would
        // complete before this outer timeout fires); the outer timeout guards pending reads.
        timeout_at(
            auth_deadline,
            auth::host_exchange(
                &mut reader,
                &mut writer,
                &secret,
                &channel,
                config.max_line_bytes,
                auth_deadline,
            ),
        )
        .await
        .map_err(|_| Error::Timeout("auth"))??;
        let mut wire = Wire {
            reader,
            writer,
            partial: Vec::new(),
            outbox: Vec::new(),
            max_line: config.max_line_bytes,
            next_id: 1,
        };

        // The bridge greets unsolicited; the explicit hello then fixes the baseline revision.
        let first = match wire.read_frame().await? {
            Some(Frame::Hello(h)) if h.id.is_none() => h,
            Some(Frame::Error(e)) => {
                return Err(Error::Server {
                    code: e.code,
                    message: e.message,
                });
            }
            Some(other) => {
                return Err(Error::Protocol(format!(
                    "the first frame is {}, not hello",
                    frame_name(&other)
                )));
            }
            None => return Err(Error::Closed("hello")),
        };
        validate_hello(&first)?;
        let hello = match wire
            .request(&first.epoch, "hello", |id| Command::Hello { id })
            .await?
        {
            Frame::Hello(h) => h,
            other => {
                return Err(Error::Protocol(format!(
                    "hello answered with {}",
                    frame_name(&other)
                )));
            }
        };
        check_hello_agrees(&first, &hello)?;
        Ok(Client {
            wire,
            request_timeout: config.request_timeout,
            last_rev: hello.rev,
            hello,
            queue: VecDeque::new(),
            pending: None,
            failed: false,
        })
    }

    /// The baseline snapshot (the latest after a resync).
    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    /// Forwards a signed `permission.respond` and returns the bridge's verdict (T41). The host has
    /// only pre-filtered the request; the bridge verifies it again. An `error` frame (for example
    /// `read_only` from a bridge without a trust configuration) is [`Error::Server`]. Meant for a
    /// connection used for this one exchange: events that arrive meanwhile are epoch-checked and
    /// dropped. Any failure ends the client. The `request_timeout` is [`Error::Timeout`] naming
    /// `permission_send` before the command was written. Any failure after it was written,
    /// except an error frame (the bridge's own answer), is [`Error::AfterSend`]: the bridge may
    /// have acted on the command.
    pub async fn permission_respond(
        &mut self,
        device_fingerprint: &str,
        request: PermissionRespondRequest,
    ) -> Result<PermissionStatus, Error> {
        if self.failed || self.pending.is_some() {
            return Err(Error::Failed);
        }
        let epoch = self.hello.epoch.clone();
        let wire = &mut self.wire;
        let written = AtomicBool::new(false);
        let exchange = async {
            let id = wire.queue(|id| Command::PermissionRespond {
                id,
                device_fingerprint: device_fingerprint.to_owned(),
                request,
            })?;
            wire.flush().await?;
            written.store(true, Ordering::Relaxed);
            loop {
                match wire
                    .read_frame()
                    .await?
                    .ok_or(Error::Closed("permission_result"))?
                {
                    Frame::PermissionResult(r) if r.id == id => return Ok(r.status),
                    Frame::Event(e) => check_epoch(&epoch, &e.epoch)?,
                    Frame::Gap(g) => check_epoch(&epoch, &g.epoch)?,
                    Frame::Error(e) if e.id.is_none() || e.id.as_deref() == Some(id.as_str()) => {
                        return Err(Error::Server {
                            code: e.code,
                            message: e.message,
                        });
                    }
                    other => {
                        return Err(Error::Protocol(format!(
                            "unexpected {} frame while waiting for permission_result",
                            frame_name(&other)
                        )));
                    }
                }
            }
        };
        let result = timeout(self.request_timeout, exchange)
            .await
            .unwrap_or_else(|_| {
                Err(Error::Timeout(if written.load(Ordering::Relaxed) {
                    "permission_result"
                } else {
                    "permission_send"
                }))
            })
            .map_err(|e| {
                // An error frame is the bridge's answer: it refused the command. Any other
                // failure after the write leaves open what the bridge did with it.
                if written.load(Ordering::Relaxed) && !matches!(e, Error::Server { .. }) {
                    Error::AfterSend(Box::new(e))
                } else {
                    e
                }
            });
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Replaces the budget of one `permission_respond` (the default is the configured
    /// `request_timeout`).
    pub fn set_request_timeout(&mut self, timeout: Duration) {
        self.request_timeout = timeout;
    }

    /// The revision of the last event handed out (or the baseline revision before the first).
    pub fn last_rev(&self) -> u64 {
        self.last_rev
    }

    /// Starts the stream after revision `after` instead of after the baseline: the events
    /// `after + 1 ..= hello.rev` are replayed from the bridge's ring first, in order. When the
    /// bridge no longer holds them, the stream begins with [`Item::Resync`] instead. For a caller
    /// that already holds state up to `after` in this epoch.
    ///
    /// Only valid before the first item: the stream must still sit at the baseline, and `after`
    /// must not be past it. `after == hello.rev` asks for nothing.
    pub fn replay_from(&mut self, after: u64) -> Result<(), Error> {
        let baseline = self.hello.rev;
        if self.failed
            || self.pending.is_some()
            || !self.queue.is_empty()
            || self.last_rev != baseline
        {
            return Err(Error::Protocol("the stream has already started".into()));
        }
        if after > baseline {
            return Err(Error::Protocol(format!(
                "cannot replay after rev {after}: the baseline is rev {baseline}"
            )));
        }
        if after == baseline {
            return Ok(());
        }
        self.last_rev = after;
        self.request_replay(baseline)
    }

    /// The next item of the stream, `Ok(None)` when the bridge closed the connection cleanly.
    /// Any error ends the stream: later calls return [`Error::Failed`].
    ///
    /// Cancel safe, including while a gap is being repaired: the request in flight (and its
    /// deadline, counted from when it was issued) is kept in the client, so dropping this future and
    /// calling `next` again resumes waiting for the same answer. Nothing is lost or duplicated.
    pub async fn next(&mut self) -> Result<Option<Item>, Error> {
        loop {
            if self.failed {
                return Err(Error::Failed);
            }
            if let Some(item) = self.queue.pop_front() {
                return Ok(Some(item));
            }
            match self.advance().await {
                Ok(Flow::Progress) => {}
                Ok(Flow::Eof) => return Ok(None),
                Err(e) => return Err(self.fail(e)),
            }
        }
    }

    fn fail(&mut self, error: Error) -> Error {
        self.failed = true;
        error
    }

    /// Reads one frame (and, while a request is in flight, first writes it out) and applies it.
    async fn advance(&mut self) -> Result<Flow, Error> {
        let frame = match &self.pending {
            Some(pending) => {
                let (deadline, what) = (pending.deadline, pending.what);
                let wire = &mut self.wire;
                let io = async {
                    wire.flush().await?;
                    wire.read_frame().await
                };
                match timeout_at(deadline, io).await {
                    Err(_) => return Err(Error::Timeout(what)),
                    Ok(Err(e)) => return Err(e),
                    Ok(Ok(None)) => return Err(Error::Closed(what)),
                    Ok(Ok(Some(frame))) => frame,
                }
            }
            None => match self.wire.read_frame().await? {
                Some(frame) => frame,
                None => return Ok(Flow::Eof),
            },
        };
        match self.pending.take() {
            Some(pending) => self.answer(pending, frame)?,
            None => self.step(frame)?,
        }
        Ok(Flow::Progress)
    }

    fn step(&mut self, frame: Frame) -> Result<(), Error> {
        match frame {
            Frame::Event(event) => {
                check_epoch(&self.hello.epoch, &event.epoch)?;
                if event.rev <= self.last_rev {
                    return Ok(()); // duplicate or reordered: already delivered
                }
                if self.last_rev.checked_add(1) == Some(event.rev) {
                    self.last_rev = event.rev;
                    self.queue.push_back(Item::Event(event));
                    return Ok(());
                }
                self.request_replay(event.rev)
            }
            Frame::Gap(gap) => {
                check_epoch(&self.hello.epoch, &gap.epoch)?;
                if gap.rev > self.last_rev {
                    self.request_replay(gap.rev)
                } else {
                    Ok(())
                }
            }
            Frame::Error(e) => Err(Error::Server {
                code: e.code,
                message: e.message,
            }),
            other => Err(Error::Protocol(format!(
                "unexpected {} frame in the stream",
                frame_name(&other)
            ))),
        }
    }

    fn issue(
        &mut self,
        what: &'static str,
        wanted: Wanted,
        build: impl FnOnce(String) -> Command,
    ) -> Result<(), Error> {
        let id = self.wire.queue(build)?;
        self.pending = Some(Pending {
            id,
            what,
            deadline: deadline_after(self.request_timeout),
            wanted,
        });
        Ok(())
    }

    /// Starts repairing a gap up to at least `needed_rev` with `replay{after: last_rev}`.
    fn request_replay(&mut self, needed_rev: u64) -> Result<(), Error> {
        let after = self.last_rev;
        let epoch = self.hello.epoch.clone();
        self.issue("replay", Wanted::Replay { after, needed_rev }, move |id| {
            Command::Replay {
                id,
                after,
                epoch: Some(epoch),
            }
        })
    }

    fn request_resync(&mut self) -> Result<(), Error> {
        self.issue("hello", Wanted::Resync, |id| Command::Hello { id })
    }

    /// Applies a frame that arrived while `pending` was in flight.
    fn answer(&mut self, pending: Pending, frame: Frame) -> Result<(), Error> {
        let epoch = self.hello.epoch.clone();
        match frame {
            // Live frames that arrive meanwhile are covered by the answer: the bridge writes in
            // order on this connection.
            Frame::Event(e) => {
                check_epoch(&epoch, &e.epoch)?;
                self.pending = Some(pending);
                Ok(())
            }
            Frame::Gap(g) => {
                check_epoch(&epoch, &g.epoch)?;
                self.pending = Some(pending);
                Ok(())
            }
            Frame::Replay(r) if r.id == pending.id => match pending.wanted {
                Wanted::Replay { after, needed_rev } => self.finish_replay(r, after, needed_rev),
                Wanted::Resync => Err(Error::Protocol("hello answered with replay".into())),
            },
            Frame::Hello(h) if h.id.as_deref() == Some(pending.id.as_str()) => {
                match pending.wanted {
                    Wanted::Resync => self.finish_resync(h),
                    Wanted::Replay { .. } => {
                        Err(Error::Protocol("replay answered with hello".into()))
                    }
                }
            }
            Frame::Error(e) if e.id.is_none() || e.id.as_deref() == Some(pending.id.as_str()) => {
                Err(Error::Server {
                    code: e.code,
                    message: e.message,
                })
            }
            other => Err(Error::Protocol(format!(
                "unexpected {} frame while waiting for {}",
                frame_name(&other),
                pending.what
            ))),
        }
    }

    fn finish_replay(&mut self, replay: Replay, after: u64, needed_rev: u64) -> Result<(), Error> {
        let epoch = self.hello.epoch.clone();
        check_epoch(&epoch, &replay.epoch)?;
        if replay.gap {
            if !replay.frames.is_empty() {
                return Err(Error::Protocol(
                    "replay reports a gap but carries frames".into(),
                ));
            }
            return self.request_resync();
        }
        let mut last = after;
        for frame in &replay.frames {
            check_epoch(&epoch, &frame.epoch)?;
            let expected = last
                .checked_add(1)
                .ok_or_else(|| Error::Protocol("replay runs past the last revision".into()))?;
            if frame.rev != expected {
                return Err(Error::Protocol(format!(
                    "replay is not contiguous: expected rev {expected}, got {}",
                    frame.rev
                )));
            }
            last = expected;
        }
        if last < needed_rev {
            return Err(Error::Protocol(format!(
                "replay ends at rev {last} but rev {needed_rev} was observed"
            )));
        }
        self.last_rev = last;
        self.queue
            .extend(replay.frames.into_iter().map(Item::Event));
        Ok(())
    }

    fn finish_resync(&mut self, hello: Hello) -> Result<(), Error> {
        check_epoch(&self.hello.epoch, &hello.epoch)?;
        validate_hello(&hello)?;
        if hello.rev < self.last_rev {
            return Err(Error::Protocol(format!(
                "hello rev {} is behind the revision {} already delivered",
                hello.rev, self.last_rev
            )));
        }
        self.last_rev = hello.rev;
        self.hello = hello.clone();
        self.queue.push_back(Item::Resync(hello));
        Ok(())
    }
}

fn check_hello_agrees(first: &Hello, second: &Hello) -> Result<(), Error> {
    if first.epoch != second.epoch || first.session_id != second.session_id {
        return Err(Error::Protocol(
            "the two hello answers disagree on epoch or session".into(),
        ));
    }
    if second.rev < first.rev {
        return Err(Error::Protocol(
            "the explicit hello is behind the greeting".into(),
        ));
    }
    validate_hello(second)
}

#[cfg(test)]
mod auth_budget {
    use std::fs::{DirBuilder, Permissions, remove_dir_all, set_permissions};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    use super::test_seam::CONNECT_DELAY_MS;
    use super::{Client, Config, Error};
    use crate::auth::compute_mac;

    /// Review R3-001, pinned. The ADR-0018 auth budget starts the instant just before the
    /// connect, so time the connect consumes eats into it. The seam delays 600 ms between
    /// the start and the connect; the honest bridge proof then arrives about 600 ms in —
    /// past the 250 ms deadline, but inside what a fresh post-connect budget (600 + 250 ms)
    /// would allow. Authentication must fail and the bridge must see no host proof; a
    /// budget started after the connect accepts that proof and fails this test.
    #[tokio::test]
    async fn the_connect_time_consumes_the_auth_budget() {
        // The socket and its secret, built to pass the client's pre-connect checks.
        let dir = Scratch(scratch_dir());
        let sock = dir.0.join("s-budget.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        set_permissions(&sock, Permissions::from_mode(0o600)).expect("chmod the socket");
        let secret = [0xa5u8; 32];
        let secret_path = dir.0.join("s-budget.secret");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&secret_path)
            .expect("create the secret");
        file.write_all(&secret).expect("write the secret");
        drop(file);

        // The honest bridge: a valid proof, sent the moment `auth.init` arrives.
        let bridge = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (rd, mut wr) = stream.into_split();
            let mut rd = BufReader::new(rd);
            let mut line = String::new();
            rd.read_line(&mut line).await.expect("read auth.init");
            let init: serde_json::Value =
                serde_json::from_str(line.trim()).expect("auth.init as json");
            assert_eq!(init["t"], "auth.init");
            let host_nonce = URL_SAFE_NO_PAD
                .decode(init["nonce"].as_str().expect("nonce"))
                .expect("32 bytes of base64url");
            let bridge_nonce = [2u8; 32];
            let mac = compute_mac(
                &secret,
                b"bridge",
                &host_nonce,
                &bridge_nonce,
                "s-budget.sock",
            );
            let proof = json!({
                "t": "auth.proof",
                "v": 1,
                "nonce": URL_SAFE_NO_PAD.encode(bridge_nonce),
                "mac": URL_SAFE_NO_PAD.encode(mac),
            });
            // The client may already have hung up on its (correctly) expired budget by the
            // time the proof goes out: a broken pipe here is the refusal itself, not a test
            // failure. Anything else is.
            if let Err(e) = wr.write_all(format!("{proof}\n").as_bytes()).await {
                assert!(
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ),
                    "write the bridge proof: {e}"
                );
            }
            // No host proof: the only honest next line is the client hanging up.
            let mut line = String::new();
            let read = rd.read_line(&mut line).await.expect("read after the proof");
            assert_eq!(
                read, 0,
                "the host proved itself past its deadline: {line:?}"
            );
        });

        CONNECT_DELAY_MS.store(600, Ordering::Relaxed);
        let config = Config {
            auth_timeout: Duration::from_millis(250),
            ..Config::default()
        };
        let result = Client::connect(&sock, config).await;
        CONNECT_DELAY_MS.store(0, Ordering::Relaxed);
        match result {
            Err(Error::Timeout("auth")) => {}
            other => panic!(
                "the proof arrives past the deadline counted from before the connect, but inside \
                 a fresh post-connect budget; it must be refused: {other:?}"
            ),
        }
        bridge.await.expect("the fake bridge");
    }

    /// The scratch directory, removed even when an assertion fails.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = remove_dir_all(&self.0);
        }
    }

    /// A fresh 0700 scratch directory under /tmp, named unpredictably: a predictable name
    /// under shared /tmp could be pre-created by someone else. Kept short like the
    /// integration tests' dirs, because unix socket paths are capped at 104 bytes on macOS.
    fn scratch_dir() -> PathBuf {
        let mut tag = [0u8; 4];
        getrandom::fill(&mut tag).expect("os rng");
        let name: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        let path = PathBuf::from(format!("/tmp/grc-budget-{name}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create the scratch dir");
        path
    }
}
