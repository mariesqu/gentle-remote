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
    termios::{LocalModes, OptionalActions, QueueSelector, tcflush, tcgetattr, tcsetattr},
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
            while !cancelled() {
                if disconnected() && !notified {
                    if !secret {
                        return Err(SignError::Cancelled);
                    }
                    notified = true;
                    let notice = "Phone disconnected; the passphrase will not be used.";
                    let _ = writeln!(tty, "{notice} Press Enter or Ctrl-C.");
                }
                match tty.read(&mut *bytes) {
                    Ok(_) if disconnected() => return Err(SignError::Cancelled),
                    Ok(n) if n > 0 && bytes[n - 1] == b'\n' => {
                        let value = std::str::from_utf8(&bytes[..n - 1])
                            .map_err(|_| SignError::Cancelled)?;
                        return Ok(Zeroizing::new(value.to_owned()));
                    }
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

#[test]
fn pty_prompts_discard_typeahead_and_restore_flags_on_eof_or_peer_loss() {
    for (secret, lose_peer) in [(true, false), (true, true), (false, false), (false, true)] {
        exercise_prompt(secret, lose_peer);
    }
}

#[cfg(test)]
fn exercise_prompt(secret: bool, lose_peer: bool) {
    use rustix::{
        fs::fcntl_setfl,
        pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
        termios::SpecialCodeIndex,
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
            let mut buf = [0; 128];
            if let Ok(n) = master.read(&mut buf) {
                output.extend_from_slice(&buf[..n]);
            }
            thread::sleep(Duration::from_millis(10));
        }
    };
    wait_for(&mut master, "test pairing");
    if lose_peer {
        master.write_all(b"partial").unwrap();
        guard.0.disconnected.store(true, Ordering::Relaxed);
        if secret {
            wait_for(&mut master, "the passphrase will not be used");
            assert!(!tcgetattr(&slave).unwrap().local_modes.intersects(echo));
            master.write_all(b"remainder\n").unwrap();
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
    assert_eq!(format!("{restored:?}"), format!("{original:?}"));
}
