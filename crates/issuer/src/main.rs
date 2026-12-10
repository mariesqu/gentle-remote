//! `gentle-remote-issuer`: keygen | rotate | enrol | revoke | list | serve | mint.
use std::{
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand};
use gentle_remote_issuer::{
    DEFAULT_ACTIVATE_DELAY_SECS, DEFAULT_TTL_SECS, EnrolCache, EnrolStatus, IssuerError, KeyStore,
    MintRequest,
    mint_auth::{MAX_IN_FLIGHT_MINTS, MintGate},
    serve, serve_with_mint,
};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(
    name = "gentle-remote-issuer",
    version,
    about = "Relay token issuer: ES256 keys, JWKS, token minting"
)]
struct Cli {
    /// Owner-only (0600) key file.
    #[arg(long, env = "GENTLE_REMOTE_ISSUER_KEY_FILE")]
    key_file: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the key file with a first signing key (never overwrites).
    Keygen {
        /// Value of the `iss` claim; must equal the relay's ORCA_RELAY_AUTH_ISSUER.
        #[arg(long)]
        issuer: String,
    },
    /// Add a new key; the previous key stays published until its tokens have expired.
    Rotate {
        /// Seconds before the new key signs, so the relay can fetch it first.
        #[arg(long, default_value_t = DEFAULT_ACTIVATE_DELAY_SECS)]
        activate_delay_secs: u64,
    },
    /// Enrol a host credential key for exactly one identity (prints its keyid).
    Enrol {
        /// base64url SEC1 uncompressed P-256 public key.
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        sub: String,
        #[arg(long)]
        prof: String,
        #[arg(long)]
        org: Option<String>,
        /// Write `--host-id=...` with the `=`: an id can start with `-`.
        #[arg(long)]
        host_id: String,
    },
    /// Drop revoked records (their key ids stay refused). Needs --older-than-days or --all.
    #[command(group(clap::ArgGroup::new("age").required(true).args(["older_than_days", "all"])))]
    Prune {
        #[arg(long)]
        older_than_days: Option<u64>,
        #[arg(long)]
        all: bool,
    },
    /// Stop an enrolled key minting (idempotent).
    Revoke {
        #[arg(long)]
        keyid: String,
    },
    /// List enrolled keys: keyid, status, sub, prof, org, host id, created (never the public key).
    List,
    /// Serve /jwks.json (loopback by default), and with --mint-enabled POST /v1/issuer/mint.
    Serve {
        #[arg(long, default_value = "127.0.0.1:18081")]
        bind: SocketAddr,
        /// Mount the signed mint route; refuses to start if the enrolment file is insecure.
        #[arg(long, env = "ISSUER_MINT_ENABLED")]
        mint_enabled: bool,
    },
    /// Print a host-control token to stdout.
    Mint {
        #[arg(long)]
        sub: String,
        #[arg(long)]
        prof: String,
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        host_id: String,
        #[arg(long, default_value_t = DEFAULT_TTL_SECS)]
        ttl: u64,
    },
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn run(cli: Cli) -> Result<(), IssuerError> {
    let store = KeyStore::new(cli.key_file);
    match cli.command {
        Command::Keygen { issuer } => {
            println!("generated kid={}", store.generate(&issuer, now())?);
        }
        Command::Rotate {
            activate_delay_secs,
        } => {
            let r = store.rotate(now(), activate_delay_secs)?;
            println!("rotated kid={} active_from={}", r.kid, r.active_from);
        }
        Command::Enrol {
            pubkey,
            sub,
            prof,
            org,
            host_id,
        } => {
            let who = MintRequest {
                sub,
                prof,
                org,
                relay_host_id: host_id,
            };
            println!("enrolled keyid={}", store.enrol(&pubkey, &who, now())?);
        }
        Command::Prune {
            older_than_days,
            all: _,
        } => {
            let age = older_than_days.map_or(0, |d| d.saturating_mul(86_400));
            println!("pruned {}", store.prune(age, now())?);
        }
        Command::Revoke { keyid } => {
            store.revoke(&keyid, now())?;
            println!("revoked keyid={keyid}");
        }
        Command::List => {
            for e in store.list()? {
                let status = match e.status {
                    EnrolStatus::Active => "active",
                    EnrolStatus::Revoked => "revoked",
                };
                let org = e.org.as_deref().unwrap_or("-");
                println!(
                    "{}\t{status}\t{}\t{}\t{org}\t{}\t{}",
                    e.keyid, e.sub, e.prof, e.relay_host_id, e.created
                );
            }
        }
        Command::Mint {
            sub,
            prof,
            org,
            host_id,
            ttl,
        } => {
            let req = MintRequest {
                sub,
                prof,
                org,
                relay_host_id: host_id,
            };
            println!("{}", store.load()?.mint(&req, ttl, now())?);
        }
        Command::Serve { bind, mint_enabled } => {
            store.load()?; // fail at boot on a missing or insecure key file
            if mint_enabled {
                // `serve_with_mint` repeats this check for library callers; it runs here too only
                // so the operator gets the plain `IssuerError` text, not an i/o error wrapper.
                store.enrolments(&EnrolCache::default())?;
            }
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|source| IssuerError::Io {
                    path: bind.to_string(),
                    source,
                })?;
            // The address actually bound (differs from `bind` for port 0).
            let local = listener.local_addr().unwrap_or(bind);
            // Registered before serving: a SIGTERM (the pod's stop signal) is a graceful stop, and a
            // handler that cannot be installed refuses to start instead of dying on the first signal.
            let mut term = signal(SignalKind::terminate()).map_err(|source| IssuerError::Io {
                path: "SIGTERM handler".into(),
                source,
            })?;
            eprintln!("serving JWKS on http://{local}/jwks.json");
            if mint_enabled {
                eprintln!("minting enabled on http://{local}/v1/issuer/mint");
            }
            let stop = async move {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            };
            let path = store.path().to_path_buf();
            let served = if mint_enabled {
                serve_with_mint(
                    listener,
                    path,
                    stop,
                    MintGate::new(),
                    MAX_IN_FLIGHT_MINTS,
                    None,
                )
                .await
            } else {
                serve(listener, path, stop).await
            };
            served.map_err(|source| IssuerError::Io {
                path: bind.to_string(),
                source,
            })?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
