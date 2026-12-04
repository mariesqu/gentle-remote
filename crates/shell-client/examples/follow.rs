//! Prints the event stream of one or more Gentle Shell bridge sockets, for the manual real-TUI
//! compatibility test (packages/gentle-remote-bridge/docs/real-tui-compat-test.md).
//!
//! ```text
//! cargo run -p gentle-remote-shell-client --example follow -- <socket | directory>
//! ```
//!
//! With a socket path it follows that one session. With a directory (normally
//! `<agentDir>/remote`) it follows every `s-*.sock` in it, picks up sockets that appear later
//! (`/new`, a second session) and follows a path again when it reappears with a new epoch
//! (`/reload`). It is read-only and never sends anything but `hello` and `replay`.
//!
//! Output is the session's own content (message text, tool arguments, already redacted by the
//! bridge on a best-effort basis), so do not paste it anywhere you would not paste the session.
//! Each event data is cut at 160 characters. Stop with Ctrl-C.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gentle_remote_shell_client::{Client, Config, Item};

/// Identity of a socket file: it changes when the bridge rebinds (new inode or modification time).
type Stamp = (u64, i64, i64);

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.ino(), meta.mtime(), meta.mtime_nsec()))
}

/// Remembers a failed connect per path until the socket file changes, so a dead socket is not
/// retried (and its error printed) every scan.
#[derive(Default)]
struct Backoff(HashMap<PathBuf, Stamp>);

impl Backoff {
    fn should_try(&self, path: &Path, now: Option<Stamp>) -> bool {
        self.0.get(path).is_none_or(|failed| Some(*failed) != now)
    }
    fn failed(&mut self, path: PathBuf, at: Option<Stamp>) {
        match at {
            Some(stamp) => {
                self.0.insert(path, stamp);
            }
            None => {
                self.0.remove(&path);
            }
        }
    }
    fn forget(&mut self, path: &Path) {
        self.0.remove(path);
    }
}

fn tag(path: &Path) -> String {
    path.file_stem()
        .map_or_else(|| "?".into(), |s| s.to_string_lossy().into_owned())
}

fn short(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

/// Follows one socket. `false` means the connect itself failed (the caller backs off).
async fn follow(path: PathBuf) -> bool {
    let tag = tag(&path);
    let mut client = match Client::connect(&path, Config::default()).await {
        Ok(client) => client,
        Err(e) => {
            println!("[{tag}] connect failed: {e}");
            return false;
        }
    };
    let h = client.hello();
    println!(
        "[{tag}] hello epoch={} session={} rev={} oldest_rev={} working={} question_open={}",
        h.epoch, h.session_id, h.rev, h.oldest_rev, h.working, h.question_open
    );
    loop {
        match client.next().await {
            Ok(Some(Item::Event(e))) => println!(
                "[{tag}] event rev={} kind={} {}",
                e.rev,
                e.kind,
                short(&e.data.to_string(), 160)
            ),
            Ok(Some(Item::Resync(h))) => println!(
                "[{tag}] RESYNC epoch={} rev={} oldest_rev={} working={} question_open={}",
                h.epoch, h.rev, h.oldest_rev, h.working, h.question_open
            ),
            Ok(None) => {
                println!("[{tag}] closed by the bridge (clean end of stream)");
                return true;
            }
            Err(e) => {
                println!("[{tag}] error: {e}");
                return true;
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let Some(target) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: follow <socket path | directory with s-*.sock sockets>");
        std::process::exit(2);
    };
    if !target.exists() {
        eprintln!(
            "follow: {} does not exist (expected a bridge socket or the directory holding s-*.sock sockets)",
            target.display()
        );
        std::process::exit(1);
    }
    if !target.is_dir() {
        follow(target).await;
        return;
    }
    println!(
        "watching {} for s-*.sock (Ctrl-C to stop)",
        target.display()
    );
    let active: Arc<Mutex<HashSet<PathBuf>>> = Arc::default();
    let backoff: Arc<Mutex<Backoff>> = Arc::default();
    loop {
        if let Ok(entries) = std::fs::read_dir(&target) {
            for path in entries.flatten().map(|e| e.path()) {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
                let wanted = name.is_some_and(|n| n.starts_with("s-") && n.ends_with(".sock"));
                let now = stamp(&path);
                let allowed = backoff
                    .lock()
                    .is_ok_and(|backoff| backoff.should_try(&path, now));
                if wanted && allowed && active.lock().is_ok_and(|mut set| set.insert(path.clone()))
                {
                    let active = Arc::clone(&active);
                    let backoff = Arc::clone(&backoff);
                    tokio::spawn(async move {
                        if follow(path.clone()).await {
                            if let Ok(mut backoff) = backoff.lock() {
                                backoff.forget(&path);
                            }
                        } else if let Ok(mut backoff) = backoff.lock() {
                            backoff.failed(path.clone(), now);
                        }
                        if let Ok(mut set) = active.lock() {
                            set.remove(&path);
                        }
                    });
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_path_is_not_retried_until_the_socket_file_changes() {
        let path = PathBuf::from("/x/s-a.sock");
        let mut backoff = Backoff::default();
        assert!(
            backoff.should_try(&path, Some((1, 10, 0))),
            "never failed: try"
        );
        backoff.failed(path.clone(), Some((1, 10, 0)));
        assert!(
            !backoff.should_try(&path, Some((1, 10, 0))),
            "same file: back off"
        );
        assert!(
            backoff.should_try(&path, Some((2, 10, 0))),
            "a new inode is a new socket"
        );
        assert!(
            backoff.should_try(&path, Some((1, 11, 0))),
            "a new mtime is a new socket"
        );
        assert!(
            backoff.should_try(&PathBuf::from("/x/s-b.sock"), Some((1, 10, 0))),
            "per path"
        );
        backoff.forget(&path);
        assert!(
            backoff.should_try(&path, Some((1, 10, 0))),
            "a path that connected is forgotten"
        );
    }
}
