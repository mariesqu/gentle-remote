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
use gentle_remote_relay::{ControlConfig, HostIdentity, TokenError, TokenIdentity, TokenProvider};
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

async fn run(command: Command) -> Result<(), &'static str> {
    let Command::Pair {
        relay_origin,
        relay_token_file,
        identity_file,
    } = command;
    if !url::Url::parse(&relay_origin).is_ok_and(|url| {
        url.scheme() == "https" && url.origin().ascii_serialization() == relay_origin
    }) {
        return Err("relay origin must be a canonical HTTPS origin");
    }
    let provider = Arc::new(load_token(&relay_token_file)?);
    let identity = HostIdentityStore::new(&identity_file)
        .load()
        .map_err(|_| "could not load host identity")?;
    let host = HostIdentity::from_keys(identity);
    let (mut session, offer, device) =
        pair_transport::begin(&relay_origin, &host, provider, &ControlConfig::default()).await?;
    let (terminal, _invites, deadline) = issue_offer(WallClock, offer, host.public_key())?;
    io::stdout()
        .lock()
        .write_all(terminal.as_bytes())
        .and_then(|()| io::stdout().flush())
        .map_err(|_| "could not display pairing offer")?;

    // Slice 1 stops at the transport. This socket grants no device or session access.
    let lifetime = Duration::from_millis(deadline.saturating_sub(WallClock.now_ms()));
    let _data = pair_transport::attach(
        &mut session,
        lifetime,
        &device,
        pair_transport::HANDSHAKE_TIMEOUT,
    )
    .await?;
    writeln!(io::stdout(), "Relay attached (device not registered)")
        .map_err(|_| "could not display attachment status")
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let command = Cli::parse().command;
    let result = tokio::select! {
        result = run(command) => result,
        signal = tokio::signal::ctrl_c() => {
            if signal.is_ok() {
                return ExitCode::from(130);
            }
            Err("could not listen for cancellation")
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
