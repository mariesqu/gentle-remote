//! Unlike the blocking TerminalPrompt, pairing needs cancellable reads and must never
//! accept an unterminated passphrase on EOF. Leave canonical terminal editing enabled.
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use gentle_remote_host_signer::{PassphrasePrompt, SignError};
use rustix::{
    fs::OFlags,
    termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr},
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
        let _terminal = self.0.terminal.lock().map_err(|_| SignError::Cancelled)?;
        let cancelled = || self.0.cancelled.load(Ordering::Relaxed);
        if cancelled() {
            return Err(SignError::Cancelled);
        }
        let mut tty = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(OFlags::NONBLOCK.bits() as i32)
            .open("/dev/tty")?;
        let original = tcgetattr(&tty).map_err(std::io::Error::from)?;
        let mut hidden = original.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        hidden
            .local_modes
            .insert(LocalModes::ICANON | LocalModes::ISIG);
        tcsetattr(&tty, OptionalActions::Flush, &hidden).map_err(std::io::Error::from)?;
        let result = (|| {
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
        tcsetattr(&tty, OptionalActions::Flush, &original).map_err(std::io::Error::from)?;
        result
    }
}
