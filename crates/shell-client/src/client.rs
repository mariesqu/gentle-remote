use std::collections::VecDeque;
use std::path::Path;
use std::time::Duration;

use gentle_remote_protocol::{Command, Event, Frame, Hello, MAX_LINE_BYTES};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;

use crate::Error;
use crate::guard::{check_peer, check_socket_file, current_uid};

#[derive(Debug, Clone)]
pub struct Config {
    /// The uid the socket file and the peer process must have. Defaults to this process's uid.
    pub expected_uid: u32,
    /// Longest accepted line. A longer one fails the client before it is buffered whole.
    pub max_line_bytes: usize,
    /// Budget for connecting and for the hello exchange.
    pub handshake_timeout: Duration,
    /// Budget for a replay or resync answer.
    pub request_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            expected_uid: current_uid(),
            max_line_bytes: MAX_LINE_BYTES,
            handshake_timeout: Duration::from_secs(5),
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

    async fn read_frame(&mut self) -> Result<Option<Frame>, Error> {
        match self.read_line().await? {
            None => Ok(None),
            // The serde message names the offending field, never the content.
            Some(line) => serde_json::from_slice(&line)
                .map(Some)
                .map_err(|e| Error::Protocol(format!("bad frame: {e}"))),
        }
    }

    async fn send(&mut self, command: &Command) -> Result<(), Error> {
        let mut line = serde_json::to_vec(command).map_err(|e| Error::Protocol(e.to_string()))?;
        line.push(b'\n');
        self.writer.write_all(&line).await?;
        Ok(())
    }

    /// Sends a command and waits for its answer. Live frames that arrive meanwhile are checked for
    /// the epoch and dropped: the answer (a replay or a fresh hello) covers them, because the bridge
    /// writes in order on this connection.
    async fn request(
        &mut self,
        epoch: &str,
        what: &'static str,
        limit: Duration,
        build: impl FnOnce(String) -> Command,
    ) -> Result<Frame, Error> {
        let id = format!("r{}", self.next_id);
        self.next_id += 1;
        self.send(&build(id.clone())).await?;
        timeout(limit, self.await_answer(epoch, what, &id))
            .await
            .map_err(|_| Error::Timeout(what))?
    }

    async fn await_answer(
        &mut self,
        epoch: &str,
        what: &'static str,
        id: &str,
    ) -> Result<Frame, Error> {
        loop {
            match self.read_frame().await?.ok_or(Error::Closed(what))? {
                Frame::Event(e) => check_epoch(epoch, &e.epoch)?,
                Frame::Gap(g) => check_epoch(epoch, &g.epoch)?,
                Frame::Hello(h) if h.id.as_deref() == Some(id) => return Ok(Frame::Hello(h)),
                Frame::Replay(r) if r.id == id => return Ok(Frame::Replay(r)),
                Frame::Error(e) if e.id.is_none() || e.id.as_deref() == Some(id) => {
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

fn frame_name(frame: &Frame) -> &'static str {
    match frame {
        Frame::Hello(_) => "hello",
        Frame::Event(_) => "event",
        Frame::Replay(_) => "replay",
        Frame::Gap(_) => "gap",
        Frame::Error(_) => "error",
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

/// A validated, ordered follower of one session's event stream.
pub struct Client {
    wire: Wire,
    request_timeout: Duration,
    hello: Hello,
    last_rev: u64,
    queue: VecDeque<Item>,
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

impl Client {
    /// Checks the socket file, connects, checks the peer uid, and performs the hello exchange.
    pub async fn connect(path: &Path, config: Config) -> Result<Client, Error> {
        check_socket_file(path, config.expected_uid)?;
        let stream = timeout(config.handshake_timeout, UnixStream::connect(path))
            .await
            .map_err(|_| Error::Timeout("connect"))??;
        check_peer(&stream, config.expected_uid)?;
        let (reader, writer) = stream.into_split();
        let mut wire = Wire {
            reader: BufReader::new(reader),
            writer,
            partial: Vec::new(),
            max_line: config.max_line_bytes,
            next_id: 1,
        };

        // The bridge greets unsolicited; the explicit hello then fixes the baseline revision.
        let first = match timeout(config.handshake_timeout, wire.read_frame())
            .await
            .map_err(|_| Error::Timeout("hello"))??
        {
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
            .request(&first.epoch, "hello", config.handshake_timeout, |id| {
                Command::Hello { id }
            })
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
            failed: false,
        })
    }

    /// The baseline snapshot (the latest after a resync).
    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    /// The revision of the last event handed out (or the baseline revision before the first).
    pub fn last_rev(&self) -> u64 {
        self.last_rev
    }

    /// The next item of the stream, `Ok(None)` when the bridge closed the connection cleanly.
    /// Any error ends the stream: later calls return [`Error::Failed`]. Cancel safe.
    pub async fn next(&mut self) -> Result<Option<Item>, Error> {
        loop {
            if self.failed {
                return Err(Error::Failed);
            }
            if let Some(item) = self.queue.pop_front() {
                return Ok(Some(item));
            }
            let frame = match self.wire.read_frame().await {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok(None),
                Err(e) => return Err(self.fail(e)),
            };
            if let Err(e) = self.step(frame).await {
                return Err(self.fail(e));
            }
        }
    }

    fn fail(&mut self, error: Error) -> Error {
        self.failed = true;
        error
    }

    async fn step(&mut self, frame: Frame) -> Result<(), Error> {
        match frame {
            Frame::Event(event) => {
                check_epoch(&self.hello.epoch, &event.epoch)?;
                if event.rev <= self.last_rev {
                    return Ok(()); // duplicate or reordered: already delivered
                }
                if event.rev == self.last_rev + 1 {
                    self.last_rev = event.rev;
                    self.queue.push_back(Item::Event(event));
                    return Ok(());
                }
                self.recover(event.rev).await
            }
            Frame::Gap(gap) => {
                check_epoch(&self.hello.epoch, &gap.epoch)?;
                if gap.rev > self.last_rev {
                    self.recover(gap.rev).await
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

    /// Repairs a gap up to at least `needed_rev` with `replay{after: last_rev}`, or resyncs.
    async fn recover(&mut self, needed_rev: u64) -> Result<(), Error> {
        let epoch = self.hello.epoch.clone();
        let after = self.last_rev;
        let sent_epoch = epoch.clone();
        let reply = self
            .wire
            .request(&epoch, "replay", self.request_timeout, move |id| {
                Command::Replay {
                    id,
                    after,
                    epoch: Some(sent_epoch),
                }
            })
            .await?;
        let Frame::Replay(replay) = reply else {
            return Err(Error::Protocol(format!(
                "replay answered with {}",
                frame_name(&reply)
            )));
        };
        check_epoch(&epoch, &replay.epoch)?;
        if replay.gap {
            if !replay.frames.is_empty() {
                return Err(Error::Protocol(
                    "replay reports a gap but carries frames".into(),
                ));
            }
            return self.resync().await;
        }
        let mut expected = after + 1;
        for frame in &replay.frames {
            check_epoch(&epoch, &frame.epoch)?;
            if frame.rev != expected {
                return Err(Error::Protocol(format!(
                    "replay is not contiguous: expected rev {expected}, got {}",
                    frame.rev
                )));
            }
            expected += 1;
        }
        if expected - 1 < needed_rev {
            return Err(Error::Protocol(format!(
                "replay ends at rev {} but rev {needed_rev} was observed",
                expected - 1
            )));
        }
        self.last_rev = expected - 1;
        self.queue
            .extend(replay.frames.into_iter().map(Item::Event));
        Ok(())
    }

    async fn resync(&mut self) -> Result<(), Error> {
        let epoch = self.hello.epoch.clone();
        let reply = self
            .wire
            .request(&epoch, "hello", self.request_timeout, |id| Command::Hello {
                id,
            })
            .await?;
        let Frame::Hello(hello) = reply else {
            return Err(Error::Protocol(format!(
                "hello answered with {}",
                frame_name(&reply)
            )));
        };
        check_epoch(&epoch, &hello.epoch)?;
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
