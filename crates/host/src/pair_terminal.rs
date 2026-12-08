//! Unlike the blocking TerminalPrompt, pairing needs cancellable reads and must never
//! accept an unterminated passphrase on EOF. Leave canonical terminal editing enabled.
use std::{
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
    terminal: Mutex<()>,
}

pub struct PairTerminalPrompt(Arc<State>);
pub struct RestoreOnExit(Arc<State>);

impl PairTerminalPrompt {
    pub fn new() -> (Self, RestoreOnExit) {
        let state = Arc::new(State::default());
        (Self(state.clone()), RestoreOnExit(state))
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
        self.read_terminal(Path::new("/dev/tty"), purpose)
    }
}

impl PairTerminalPrompt {
    fn read_terminal(&self, path: &Path, purpose: &str) -> Result<Zeroizing<String>, SignError> {
        let _terminal = self.0.terminal.lock().map_err(|_| SignError::Cancelled)?;
        let cancelled = || self.0.cancelled.load(Ordering::Relaxed);
        if cancelled() {
            return Err(SignError::Cancelled);
        }
        let mut tty = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(OFlags::NONBLOCK.bits() as i32)
            .open(path)?;
        let original = tcgetattr(&tty).map_err(std::io::Error::from)?;
        let mut hidden = original.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        hidden
            .local_modes
            .insert(LocalModes::ICANON | LocalModes::ISIG);
        tcsetattr(&tty, OptionalActions::Now, &hidden).map_err(std::io::Error::from)?;
        let result = (|| {
            tcflush(&tty, QueueSelector::IFlush).map_err(std::io::Error::from)?;
            writeln!(tty, "Passphrase to {purpose}:")?;
            let mut bytes = Zeroizing::new([0u8; 4096]);
            while !cancelled() {
                match tty.read(&mut *bytes) {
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

#[cfg(unix)]
#[test]
fn incomplete_passphrase_eof_restores_terminal_flags() {
    use rustix::{
        fs::fcntl_setfl,
        pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
        termios::SpecialCodeIndex,
    };
    use std::{ffi::OsStr, fs::File, os::unix::ffi::OsStrExt, thread, time::Instant};

    let (prompt, _restore) = PairTerminalPrompt::new();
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

    let worker = thread::spawn(move || prompt.read_terminal(&path, "test pairing"));
    let deadline = Instant::now() + Duration::from_secs(3);
    // Read the prompt before typing so the initial input flush has completed.
    while !matches!(master.read(&mut [0; 128]), Ok(n) if n > 0) {
        assert!(Instant::now() < deadline, "no prompt");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!tcgetattr(&slave).unwrap().local_modes.intersects(echo));
    // In canonical mode the first VEOF only releases the buffered bytes; a second VEOF on an
    // empty line is the end of input on every platform, so send both.
    master.write_all(b"incomplete\x04").unwrap();
    thread::sleep(Duration::from_millis(50));
    master.write_all(b"\x04").unwrap();
    while !worker.is_finished() {
        assert!(Instant::now() < deadline, "EOF did not end the read");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(worker.join().unwrap(), Err(SignError::Cancelled)));
    let restored = tcgetattr(&slave).unwrap();
    assert_eq!(format!("{restored:?}"), format!("{original:?}"));
}
