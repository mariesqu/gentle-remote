//! Unlike the blocking TerminalPrompt, pairing needs cancellable reads and must never
//! accept an unterminated passphrase on EOF. Leave canonical terminal editing enabled.
use std::{
    fmt::Arguments,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use gentle_remote_host_signer::{PassphrasePrompt, SignError};
use rustix::{
    fs::OFlags,
    termios::{
        LocalModes, OptionalActions, QueueSelector, SpecialCodeIndex, tcflush, tcgetattr, tcsetattr,
    },
};
use zeroize::Zeroizing;

#[derive(Default)]
struct State {
    cancelled: AtomicBool,
    disconnected: AtomicBool,
    terminal: Mutex<()>,
}

#[derive(Clone)]
pub struct PairTerminalPrompt(Arc<State>);
pub struct RestoreOnExit(Arc<State>);
type PromptResult = Result<Zeroizing<String>, SignError>;

impl PairTerminalPrompt {
    pub fn new() -> (Self, RestoreOnExit) {
        let state = Arc::new(State::default());
        (Self(state.clone()), RestoreOnExit(state))
    }
}

impl RestoreOnExit {
    pub async fn disconnected(&self) {
        use std::sync::TryLockError::WouldBlock;
        self.0.disconnected.store(true, Ordering::Relaxed);
        while matches!(self.0.terminal.try_lock(), Err(WouldBlock)) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for RestoreOnExit {
    fn drop(&mut self) {
        self.0.cancelled.store(true, Ordering::Relaxed);
        // The worker holds this only while it owns the terminal mode, not while signing.
        drop(self.0.terminal.lock());
    }
}

impl PassphrasePrompt for PairTerminalPrompt {
    fn passphrase(&mut self, purpose: &str) -> Result<Zeroizing<String>, SignError> {
        let tty = Path::new("/dev/tty");
        self.read_terminal(tty, format_args!("Passphrase to {purpose}:"), true)
    }
}

impl PairTerminalPrompt {
    pub fn read_terminal(&self, path: &Path, msg: Arguments<'_>, secret: bool) -> PromptResult {
        let _terminal = self.0.terminal.lock().map_err(|_| SignError::Cancelled)?;
        let cancelled = || self.0.cancelled.load(Ordering::Relaxed);
        let disconnected = || self.0.disconnected.load(Ordering::Relaxed);
        if cancelled() || disconnected() {
            return Err(SignError::Cancelled);
        }
        let mut tty = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(OFlags::NONBLOCK.bits() as i32)
            .open(path)?;
        let original = tcgetattr(&tty).map_err(std::io::Error::from)?;
        let mut hidden = original.clone();
        if secret {
            // rustix does not expose _POSIX_VDISABLE. Fail closed on other targets.
            if !crate::prompts_supported() {
                return Err(SignError::Io(std::io::ErrorKind::Unsupported.into()));
            }
            let disabled = if cfg!(target_os = "linux") { 0 } else { 0xff };
            hidden.special_codes[SpecialCodeIndex::VEOL] = disabled;
            hidden.special_codes[SpecialCodeIndex::VEOL2] = disabled;
            hidden
                .local_modes
                .remove(LocalModes::ECHO | LocalModes::ECHONL);
        }
        hidden
            .local_modes
            .insert(LocalModes::ICANON | LocalModes::ISIG);
        tcsetattr(&tty, OptionalActions::Now, &hidden).map_err(std::io::Error::from)?;
        let result = (|| {
            tcflush(&tty, QueueSelector::IFlush).map_err(std::io::Error::from)?;
            writeln!(tty, "{msg}")?;
            let mut bytes = Zeroizing::new([0u8; 4096]);
            let mut notified = false;
            let mut notice = Vec::new();
            while !cancelled() {
                if disconnected() && !notified {
                    if !secret {
                        return Err(SignError::Cancelled);
                    }
                    notified = true;
                    notice = b"Phone disconnected; the passphrase will not be used. Press Enter or Ctrl-C.\n".to_vec();
                }
                // Keep unwritten bytes while the output queue is full; echo stays off.
                while !notice.is_empty() {
                    match tty.write(&notice) {
                        Ok(n) if n > 0 => drop(notice.drain(..n)),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        _ => notice.clear(),
                    }
                }
                match tty.read(&mut *bytes) {
                    Ok(0) => return Err(SignError::Cancelled),
                    Ok(n) if bytes[n - 1] == b'\n' => {
                        if disconnected() {
                            return Err(SignError::Cancelled);
                        }
                        let value = std::str::from_utf8(&bytes[..n - 1])
                            .map_err(|_| SignError::Cancelled)?;
                        return Ok(Zeroizing::new(value.to_owned()));
                    }
                    // A canonical read can return a partial chunk without ending the input.
                    Ok(_) if disconnected() => continue,
                    Ok(_) => return Err(SignError::Cancelled),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                        return Err(SignError::Cancelled);
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Err(SignError::Cancelled)
        })();
        let flushed = tcflush(&tty, QueueSelector::IFlush);
        tcsetattr(&tty, OptionalActions::Now, &original).map_err(std::io::Error::from)?;
        flushed.map_err(std::io::Error::from)?;
        result
    }
}

#[cfg(test)]
use rustix::process::Signal;

#[tokio::test]
async fn pty_prompts_discard_typeahead_and_restore_flags_on_abort() {
    for (secret, lose_peer) in [(true, false), (true, true), (false, false), (false, true)] {
        exercise_prompt(secret, lose_peer, None, false).await;
    }
    for signal in [Signal::TERM, Signal::HUP] {
        exercise_prompt(true, false, Some(signal), false).await;
    }
}

#[tokio::test]
async fn pty_disconnect_notice_survives_a_full_output_queue() {
    exercise_prompt(true, true, None, true).await;
}

#[cfg(test)]
async fn exercise_prompt(
    secret: bool,
    lose_peer: bool,
    termination: Option<Signal>,
    full_output: bool,
) {
    use rustix::{
        fs::fcntl_setfl,
        pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
    };
    use std::{ffi::OsStr, fs::File, os::unix::ffi::OsStrExt, thread, time::Instant};

    let (prompt, guard) = PairTerminalPrompt::new();
    let mut master = File::from(openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap());
    fcntl_setfl(&master, OFlags::NONBLOCK).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let path = Path::new(OsStr::from_bytes(name.as_bytes())).to_owned();
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlags::NOCTTY.bits() as i32)
        .open(&path)
        .unwrap();
    let mut original = tcgetattr(&slave).unwrap();
    let echo = LocalModes::ECHO | LocalModes::ECHONL;
    original.local_modes.insert(echo);
    original.special_codes[SpecialCodeIndex::VEOF] = 4;
    original.special_codes[SpecialCodeIndex::VEOL] = b'#';
    original.special_codes[SpecialCodeIndex::VEOL2] = b'@';
    tcsetattr(&slave, OptionalActions::Now, &original).unwrap();

    if !secret {
        master.write_all(b"yes\n").unwrap();
    }
    let worker =
        thread::spawn(move || prompt.read_terminal(&path, format_args!("test pairing"), secret));
    let deadline = Instant::now() + Duration::from_secs(3);
    let wait_for = |master: &mut File, marker: &str| {
        let mut output = Vec::new();
        while !output.windows(marker.len()).any(|w| w == marker.as_bytes()) {
            assert!(Instant::now() < deadline, "missing prompt or notice");
            let mut buf = [0; 4096];
            if let Ok(n) = master.read(&mut buf) {
                output.extend_from_slice(&buf[..n]);
            }
            thread::sleep(Duration::from_millis(10));
        }
    };
    wait_for(&mut master, "test pairing");
    if let Some(signal) = termination {
        use rustix::process::{getpid, kill_process};
        use tokio::signal::unix::{SignalKind, signal as listen};
        assert!(!tcgetattr(&slave).unwrap().local_modes.intersects(echo));
        let _prevent_default = listen(SignalKind::from_raw(signal.as_raw())).unwrap();
        let stop = super::cancellation();
        tokio::pin!(stop);
        assert!(futures_util::poll!(&mut stop).is_pending());
        master.write_all(b"partial").unwrap();
        kill_process(getpid(), signal).unwrap();
        let event = tokio::time::timeout(Duration::from_secs(1), stop)
            .await
            .expect("termination not routed");
        let past_commit_point = std::cell::Cell::new(false);
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("registry");
        std::fs::write(&registry, b"original").unwrap();
        let work = async { std::fs::write(&registry, b"changed").map_err(|e| e.to_string()) };
        assert!(
            super::interrupted(&past_commit_point, event, work)
                .await
                .is_none()
        );
        assert_eq!(std::fs::read(&registry).unwrap(), b"original");
        drop(guard);
    } else if lose_peer {
        master.write_all(b"partial").unwrap();
        if full_output {
            // Fill the slave's output queue; the master is not drained until the notice is due.
            fcntl_setfl(&slave, OFlags::NONBLOCK).unwrap();
            while (&slave).write(&[b'x'; 256]).is_ok() {}
        }
        guard.0.disconnected.store(true, Ordering::Relaxed);
        if full_output {
            thread::sleep(Duration::from_millis(200));
            assert!(!worker.is_finished());
        }
        if secret {
            wait_for(&mut master, "the passphrase will not be used");
            assert!(!tcgetattr(&slave).unwrap().local_modes.intersects(echo));
            master.write_all(b"abc#def@ghi").unwrap();
            thread::sleep(Duration::from_millis(100));
            assert!(
                !worker.is_finished(),
                "alternate EOL ended the hidden prompt"
            );
            // A VEOF with buffered bytes can release a nonempty partial read.
            master.write_all(b"\x04").unwrap();
            thread::sleep(Duration::from_millis(100));
            assert!(
                !worker.is_finished(),
                "partial read ended the hidden prompt"
            );
            assert!(!tcgetattr(&slave).unwrap().local_modes.intersects(echo));
            master.write_all(b"\n").unwrap();
        }
    } else if secret {
        assert!(!tcgetattr(&slave).unwrap().local_modes.intersects(echo));
        master.write_all(b"incomplete\x04").unwrap();
        thread::sleep(Duration::from_millis(50));
        master.write_all(b"\x04").unwrap();
    } else {
        master.write_all(b"no\n").unwrap();
    }
    while !worker.is_finished() {
        assert!(Instant::now() < deadline, "prompt worker did not stop");
        thread::sleep(Duration::from_millis(10));
    }
    let result = worker.join().unwrap();
    if secret || lose_peer {
        assert!(matches!(result, Err(SignError::Cancelled)));
    } else {
        assert!(result.is_ok_and(|answer| answer.as_str() == "no"));
    }
    let restored = tcgetattr(&slave).unwrap();
    assert_eq!(restored.special_codes[SpecialCodeIndex::VEOL], b'#');
    assert_eq!(restored.special_codes[SpecialCodeIndex::VEOL2], b'@');
    assert_eq!(format!("{restored:?}"), format!("{original:?}"));
}
