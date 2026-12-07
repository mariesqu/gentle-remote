use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand};
use gentle_remote_host::{issue_offer, pair_transport};
use gentle_remote_host_identity::HostIdentityStore;
use gentle_remote_pairing::Clock;
use gentle_remote_relay::{
    ControlConfig, ControlSession, HostIdentity, TokenError, TokenIdentity, TokenProvider,
};
use tokio::time::{Instant, sleep_until, timeout};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "gentle-remote")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show a pairing offer and wait for a peer frame confirming the relay connection.
    Pair {
        /// Canonical HTTPS relay origin, with no path or trailing slash.
        #[arg(long)]
        relay_origin: String,
        /// Private file (0600 or stricter) containing one freshly minted routing JWT.
        #[arg(long)]
        relay_token_file: PathBuf,
        /// Existing private host identity file.
        #[arg(long)]
        identity_file: PathBuf,
    },
}

struct FileToken(Zeroizing<String>);

impl TokenProvider for FileToken {
    async fn token(&self) -> Result<String, TokenError> {
        Ok(self.0.to_string())
    }
}

#[cfg(unix)]
fn load_token(path: &Path) -> Result<FileToken, &'static str> {
    let bytes = gentle_remote_host_signer::read_blob(path)
        .map_err(|_| "relay token file must be private (0600 or stricter)")?;
    let jwt = std::str::from_utf8(&bytes)
        .map_err(|_| "invalid relay token")?
        .trim();
    if jwt.split('.').count() != 3
        || jwt.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
        || TokenIdentity::parse(jwt).is_err()
    {
        return Err("invalid relay token");
    }
    Ok(FileToken(Zeroizing::new(jwt.to_owned())))
}

#[cfg(not(unix))]
fn load_token(_: &Path) -> Result<FileToken, &'static str> {
    Err("relay token file permissions require Unix")
}

struct WallClock;

impl Clock for WallClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    }
}

async fn display_offer(
    deadline: Instant,
    write: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> Result<(), String> {
    tokio::select! {
        biased;
        () = sleep_until(deadline) => Err("pairing invite expired".into()),
        result = pair_transport::display(write) =>
            result.map_err(|_| "could not display pairing offer".into()),
    }
}

async fn run(command: Command, slot: &mut Option<ControlSession<FileToken>>) -> Result<(), String> {
    let Command::Pair {
        relay_origin,
        relay_token_file,
        identity_file,
    } = command;
    if !url::Url::parse(&relay_origin).is_ok_and(|url| {
        url.scheme() == "https" && url.origin().ascii_serialization() == relay_origin
    }) {
        return Err("relay origin must be a canonical HTTPS origin".into());
    }
    let provider = Arc::new(load_token(&relay_token_file)?);
    let identity = HostIdentityStore::new(&identity_file)
        .load()
        .map_err(|_| "could not load host identity")?;
    let host = HostIdentity::from_keys(identity);
    let (session, offer, device) =
        pair_transport::begin(&relay_origin, &host, provider, &ControlConfig::default()).await?;
    let session = slot.insert(session);
    let (terminal, _invites, deadline) = issue_offer(WallClock, offer, host.public_key())?;
    display_offer(deadline, move || {
        let mut out = io::stdout().lock();
        out.write_all(terminal.as_bytes())?;
        out.flush()
    })
    .await?;

    // Slice 1 stops at the transport. This socket grants no device or session access.
    let data = pair_transport::attach(
        session,
        deadline,
        &device,
        pair_transport::HANDSHAKE_TIMEOUT,
    )
    .await?;
    drop(data);
    drop(slot.take());
    timeout(
        Duration::from_secs(2),
        pair_transport::display(|| {
            writeln!(io::stdout(), "Relay attached (device not registered)")
        }),
    )
    .await
    .map_err(|_| "attachment status output timed out")?
    .map_err(|_| "could not display attachment status".into())
}

async fn report_error(message: String) -> ExitCode {
    let write = pair_transport::display(move || writeln!(io::stderr(), "{message}"));
    let _ = timeout(Duration::from_secs(2), write).await;
    ExitCode::FAILURE
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut session = None;
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    let result = tokio::select! {
        biased;
        signal = &mut interrupt => {
            if signal.is_ok() {
                return pair_transport::cancel(session).await;
            }
            return report_error("could not listen for cancellation".into()).await;
        }
        result = async {
            // Test the CLI's actual writer and signal loop without making a network connection.
            #[cfg(all(unix, debug_assertions, feature = "cli-test-transport"))]
            if let Some(mode) = std::env::var_os("GENTLE_REMOTE_TEST_BLOCKED_OFFER") {
                let ms = if mode == "timeout" { 100 } else { 30_000 };
                return display_offer(Instant::now() + Duration::from_millis(ms), || {
                    eprintln!("writing test offer");
                    io::stdout().lock().write_all(&vec![b'x'; 1 << 20])
                }).await;
            }
            run(Cli::parse().command, &mut session).await
        } => result,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            drop(session);
            tokio::select! {
                biased;
                _ = &mut interrupt => ExitCode::from(130),
                code = report_error(message) => code,
            }
        }
    }
}
