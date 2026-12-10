use std::{
    cell::Cell,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand};
use gentle_remote_attestation::{ExpectedApp, HttpRevocationSource, SystemClock, Verifier};
use gentle_remote_host::{
    approvals::{Approvals, BridgeApprovals},
    issue_offer,
    mint_key::{self, Mode},
    pair_session::PairSession,
    pair_transport,
    requests::{BridgePrompts, Prompts},
    revoke,
    serve::Serve,
    serve_run::{self, FileTokens, RelayLink},
    sessions::{BridgeSessions, NoAgentDir, SessionSource, tilde},
    subscribe::{BridgeFeeds, NoFeeds, SessionFeeds},
};
use gentle_remote_host_identity::HostIdentityStore;
use gentle_remote_host_signer::{PassphraseSigner, Signer};
use gentle_remote_shell_client::default_agent_dir;
#[cfg(unix)]
mod pair_terminal;
use gentle_remote_host_trust::{StartCheck, StartError};
use gentle_remote_pairing::{
    ClaimedSecurityLevel, Clock, ConfirmPrompt, Fingerprint, PromptFailed,
};
use gentle_remote_relay::{
    BackoffConfig, ControlConfig, ControlSession, HostIdentity, TokenError, TokenProvider,
};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "gentle-remote")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Pair an attested phone with local confirmation and a signed trust change.
    /// Local pairing prompts require Linux or macOS.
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
        /// Existing approved-device registry file (updated on successful pairing).
        #[arg(long)]
        registry_file: PathBuf,
        /// Existing passphrase-protected registry signing key file.
        #[arg(long)]
        signer_file: PathBuf,
        /// Expected Android application package name.
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        app_package: String,
        /// Allowed Android app signing certificate SHA-256 digest (64 hex digits; repeatable).
        #[arg(long, required = true, value_parser = parse_digest)]
        app_cert_sha256: Vec<[u8; 32]>,
    },
    /// Serve paired phones in the foreground until Ctrl-C, SIGTERM or SIGHUP: reconnect to the
    /// relay, admit only activated devices and answer `host.info` and the read-only
    /// `session.list` (every live Gentle Shell session on this Mac). There is no signer and no
    /// passphrase prompt; run `pair` first.
    Serve {
        /// Existing private host identity file.
        #[arg(long)]
        identity_file: PathBuf,
        /// Existing approved-device registry file (read only, re-checked every few seconds).
        #[arg(long)]
        registry_file: PathBuf,
        /// Canonical HTTPS relay origin, with no path or trailing slash.
        #[arg(long)]
        relay_origin: String,
        /// Private file (0600 or stricter) holding a routing JWT for this host. It is re-read
        /// before every use, so replace it with a fresh token for the same host before it expires.
        #[arg(long)]
        relay_token_file: PathBuf,
        /// Gentle Shell agent directory whose sessions `session.list` shows. Defaults to what the
        /// session bridge uses: $GENTLE_PI_AGENT_HOME, else $PI_CODING_AGENT_DIR, else
        /// $HOME/.pi/agent.
        #[arg(long)]
        agent_dir: Option<PathBuf>,
        /// Let a paired phone send signed replies (`session.prompt`) and approvals
        /// (`permission.respond`) to the sessions of the agent directory. Needs an agent directory.
        #[arg(long)]
        allow_phone_input: bool,
    },
    /// Remove a paired phone with one signed registry change, or list the paired phones with
    /// --list. Select a phone by fingerprint prefix (8 or more hex characters) or exact label.
    /// Removing needs Linux or macOS (terminal confirmation and hidden passphrase prompt).
    Revoke {
        /// Existing approved-device registry file (updated on revocation).
        #[arg(long)]
        registry_file: PathBuf,
        /// Existing passphrase-protected registry signing key file (not needed for --list).
        #[arg(long, required_unless_present = "list")]
        signer_file: Option<PathBuf>,
        /// Print the paired phones and exit; asks for no passphrase and changes nothing.
        #[arg(long, conflicts_with = "selector")]
        list: bool,
        /// Fingerprint prefix or exact label of the phone to remove.
        #[arg(required_unless_present = "list")]
        selector: Option<String>,
    },
    /// Create the host identity, passphrase-protected registry signer and empty device
    /// registry that `pair` needs. Each path must be new, in a private directory you own.
    /// Requires Linux or macOS (hidden passphrase prompt).
    Init {
        /// New host identity file.
        #[arg(long)]
        identity_file: PathBuf,
        /// New passphrase-protected registry signing key file.
        #[arg(long)]
        signer_file: PathBuf,
        /// New approved-device registry file.
        #[arg(long)]
        registry_file: PathBuf,
        /// New relay-pass credential: a private key file (0600) that `serve` signs its pass
        /// requests with. Init prints the public key to enrol on the relay server. Without it,
        /// `init` creates the three files above only; `mint-key` can create it later.
        #[arg(long)]
        mint_key_file: Option<PathBuf>,
    },
    /// Create the relay-pass credential on an install that predates it, or rotate it. Prints
    /// the public key to enrol on the relay server. Rotation is two steps so the host never
    /// has no working key: --rotate writes a second key beside the first, and --activate
    /// moves it over the first once it is enrolled.
    MintKey {
        /// The relay-pass credential file (created if absent; never replaced except by
        /// --activate).
        #[arg(long)]
        mint_key_file: PathBuf,
        /// Existing host identity file; its relay host ID is printed for the enrol command.
        #[arg(
            long,
            required_unless_present = "activate",
            conflicts_with = "activate"
        )]
        identity_file: Option<PathBuf>,
        /// Write a second credential beside the current one (`<file>.new`).
        #[arg(long, conflicts_with = "activate")]
        rotate: bool,
        /// Move the second credential over the current one, then revoke the old key.
        #[arg(long)]
        activate: bool,
    },
}

fn parse_digest(value: &str) -> Result<[u8; 32], &'static str> {
    let mut digest = [0; 32];
    hex::decode_to_slice(value, &mut digest).map_err(|_| "expected 64 hex digits")?;
    Ok(digest)
}

struct FileToken(Zeroizing<String>);

impl TokenProvider for FileToken {
    async fn token(&self) -> Result<String, TokenError> {
        Ok(self.0.to_string())
    }
}

fn load_token(path: &Path) -> Result<FileToken, &'static str> {
    serve_run::read_token(path).map(FileToken)
}

fn check_origin(origin: &str) -> Result<(), &'static str> {
    if url::Url::parse(origin)
        .is_ok_and(|url| url.scheme() == "https" && url.origin().ascii_serialization() == origin)
    {
        return Ok(());
    }
    Err("relay origin must be a canonical HTTPS origin")
}

/// Output lines go to a thread of their own, so a stalled terminal never blocks serving.
/// A full queue drops the line; `None` ends the thread after the lines before it. The thread is
/// never joined: exit waits for its `done` signal only briefly, because a thread stuck in a
/// write to a stalled terminal must not keep the process (or the runtime) alive.
#[derive(Clone)]
struct Lines {
    tx: std::sync::mpsc::SyncSender<Option<String>>,
    /// Lines refused by a full queue since the writer last reported.
    dropped: Arc<std::sync::atomic::AtomicU64>,
}

const QUEUE: usize = 256;

impl Lines {
    fn start() -> (Self, tokio::sync::oneshot::Receiver<()>) {
        let (lines, rx) = Self::with_capacity(QUEUE);
        let (done, finished) = tokio::sync::oneshot::channel();
        let dropped = lines.dropped.clone();
        std::thread::spawn(move || {
            pump(&rx, &dropped, &mut io::stdout());
            let _ = done.send(());
        });
        (lines, finished)
    }

    fn with_capacity(capacity: usize) -> (Self, std::sync::mpsc::Receiver<Option<String>>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(capacity);
        let lines = Self {
            tx,
            dropped: Arc::default(),
        };
        (lines, rx)
    }

    fn print(&self, line: impl Into<String>) {
        if self.tx.try_send(Some(line.into())).is_err() {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Write queued lines until the `None` marker or a write error. Lines the full queue refused
/// are reported once, when the queue has drained and again at the end, so they never vanish
/// silently.
fn pump(
    rx: &std::sync::mpsc::Receiver<Option<String>>,
    dropped: &std::sync::atomic::AtomicU64,
    out: &mut impl Write,
) {
    let emit = |out: &mut dyn Write, line: &str| {
        writeln!(out, "{line}").and_then(|()| out.flush()).is_ok()
    };
    let report = |out: &mut dyn Write| {
        let count = dropped.swap(0, std::sync::atomic::Ordering::Relaxed);
        count == 0
            || emit(
                out,
                &format!("Output dropped {count} lines (stdout was blocked)"),
            )
    };
    loop {
        let next = match rx.try_recv() {
            Ok(next) => next,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if !report(out) {
                    return;
                }
                match rx.recv() {
                    Ok(next) => next,
                    Err(_) => break,
                }
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
        };
        let Some(line) = next else { break };
        if !emit(out, &line) {
            return;
        }
    }
    report(out);
}

const PHONE_INPUT_LINE: &str = "Phone input allowed: approvals and replies (signed, fingerprint)";

type PhoneInput = (Arc<dyn Prompts>, Arc<dyn Approvals>);

/// The signed prompt and approval sources when `--allow-phone-input` is given; both live in the
/// agent directory, so it is required.
fn phone_input(allow: bool, agent_dir: Option<&Path>) -> Result<Option<PhoneInput>, String> {
    if !allow {
        return Ok(None);
    }
    let dir = agent_dir
        .ok_or("--allow-phone-input needs an agent directory; pass --agent-dir")?
        .to_path_buf();
    Ok(Some((
        Arc::new(BridgePrompts::new(dir.clone())),
        Arc::new(BridgeApprovals::new(dir)),
    )))
}

/// Opens the serve core: with signed phone input both the prompt and the approval source are
/// wired, without it the core takes neither.
fn open_serve(
    registry_file: PathBuf,
    host: Arc<HostIdentity>,
    sessions: Arc<dyn SessionSource>,
    feeds: Arc<dyn SessionFeeds>,
    phone_input: Option<PhoneInput>,
    events: impl Fn(gentle_remote_host::serve::Event) + Send + Sync + 'static,
) -> Result<Arc<Serve>, &'static str> {
    match phone_input {
        Some((prompts, approvals)) => Serve::open_signed(
            registry_file,
            host,
            sessions,
            feeds,
            prompts,
            Some(approvals),
            events,
        ),
        None => Serve::open_full(registry_file, host, sessions, feeds, events),
    }
}

async fn run_serve(
    identity_file: PathBuf,
    registry_file: PathBuf,
    relay_origin: String,
    relay_token_file: PathBuf,
    agent_dir: Option<PathBuf>,
    allow_phone_input: bool,
    stop: &CancellationToken,
) -> Result<(), String> {
    check_origin(&relay_origin)?;
    // Without an agent directory serve still runs: the phone's list is just unavailable.
    let agent_dir =
        agent_dir.or_else(|| default_agent_dir(|name| std::env::var_os(name).map(PathBuf::from)));
    let phone_input = phone_input(allow_phone_input, agent_dir.as_deref())?;
    let (sessions, feeds, session_line): (Arc<dyn SessionSource>, Arc<dyn SessionFeeds>, String) =
        match agent_dir {
            Some(agent_dir) => {
                let feeds = BridgeFeeds::new(&agent_dir);
                let source = BridgeSessions::new(agent_dir);
                let home = std::env::var_os("HOME").map(PathBuf::from);
                let shown = tilde(&source.socket_dir(), home.as_deref());
                (
                    Arc::new(source),
                    Arc::new(feeds),
                    format!("Session list: {shown}"),
                )
            }
            None => (
                Arc::new(NoAgentDir),
                Arc::new(NoFeeds),
                "Session list unavailable: agent directory not found; pass --agent-dir".into(),
            ),
        };
    let provider = Arc::new(FileTokens::open(&relay_token_file)?);
    let identity = HostIdentityStore::new(&identity_file)
        .load()
        .map_err(|_| "could not load host identity")?;
    let host = Arc::new(HostIdentity::from_keys(identity));
    let (lines, writer) = Lines::start();
    let events = {
        let lines = lines.clone();
        move |event: gentle_remote_host::serve::Event| lines.print(event.line())
    };
    let allowed = phone_input.is_some();
    let serve = open_serve(
        registry_file,
        host.clone(),
        sessions,
        feeds,
        phone_input,
        events,
    )?;
    let (counter, digest) = serve
        .head_summary()
        .ok_or("could not verify approved device registry")?;
    lines.print(format!(
        "Serving paired phones for relay host {} at registry head {counter} {}",
        host.relay_host_id(),
        &hex::encode(digest)[..12]
    ));
    lines.print(session_line);
    if allowed {
        lines.print(PHONE_INPUT_LINE);
    }
    let status = {
        let lines = lines.clone();
        move |line: &str| lines.print(line)
    };
    let backoff = BackoffConfig {
        cap: Duration::from_secs(30),
        ..BackoffConfig::default()
    };
    serve_run::run(
        serve,
        host,
        RelayLink {
            director: relay_origin,
            control: ControlConfig::default(),
            backoff,
        },
        provider,
        status,
        stop.clone(),
    )
    .await;
    let _ = lines.tx.try_send(None);
    let _ = timeout(Duration::from_secs(2), writer).await;
    Ok(())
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

/// The confirmation answer: `yes`, or `yes` followed by the CR that a terminal with ICRNL
/// off (raw or odd line settings) leaves in front of the newline. Nothing else counts.
#[cfg(unix)]
fn is_yes(line: &str) -> bool {
    matches!(line, "yes" | "yes\r")
}

struct LocalConsent(#[cfg(unix)] pair_terminal::PairTerminalPrompt);

impl ConfirmPrompt for LocalConsent {
    fn confirm(
        &mut self,
        fingerprint: &Fingerprint,
        label: &str,
        level: ClaimedSecurityLevel,
        verified: bool,
    ) -> Result<bool, PromptFailed> {
        if !verified {
            return Err(PromptFailed);
        }
        let level = match level {
            ClaimedSecurityLevel::TrustedEnvironment => "TEE",
            ClaimedSecurityLevel::StrongBox => "StrongBox",
        };
        #[cfg(unix)]
        return self.0.read_terminal(Path::new("/dev/tty"), format_args!("Pair {label} (unverified label)? Approval key: {fingerprint} ({level}). Type yes to confirm:"), false)
            .map(|line| is_yes(&line)).map_err(|_| PromptFailed);
        #[cfg(not(unix))]
        {
            let _ = (fingerprint, label, level);
            Err(PromptFailed)
        }
    }
}

async fn run(
    command: Command,
    slot: &mut Option<ControlSession<FileToken>>,
    past_commit_point: &Cell<bool>,
    terminal_loss: &Cell<Option<&'static str>>,
    stop: &CancellationToken,
) -> Result<(), String> {
    let command = match command {
        Command::Serve {
            identity_file,
            registry_file,
            relay_origin,
            relay_token_file,
            agent_dir,
            allow_phone_input,
        } => {
            // A signal stops the loop and waits for it, then the command exits 0.
            past_commit_point.set(true);
            return run_serve(
                identity_file,
                registry_file,
                relay_origin,
                relay_token_file,
                agent_dir,
                allow_phone_input,
                stop,
            )
            .await;
        }
        Command::Init {
            identity_file,
            signer_file,
            registry_file,
            mint_key_file,
        } => {
            check_init_platform(cfg!(unix) && prompts_supported())?;
            return run_init(
                identity_file,
                signer_file,
                registry_file,
                mint_key_file,
                past_commit_point,
            )
            .await;
        }
        Command::MintKey {
            mint_key_file,
            identity_file,
            rotate,
            activate,
        } => {
            let mode = match (rotate, activate) {
                (_, true) => Mode::Activate,
                (true, _) => Mode::Rotate,
                _ => Mode::Create,
            };
            let out = mint_key::run(&mint_key_file, identity_file.as_deref(), mode)?;
            return write!(io::stdout(), "{out}")
                .map_err(|_| "the credential was written but could not print the result".into());
        }
        Command::Revoke {
            registry_file,
            signer_file,
            list,
            selector,
        } => {
            if list {
                return revoke::list(&registry_file, &mut io::stdout());
            }
            let (Some(signer_file), Some(selector)) = (signer_file, selector) else {
                return Err("revoke needs --signer-file and a selector".into());
            };
            check_revoke_platform(cfg!(unix) && prompts_supported())?;
            return run_revoke(registry_file, signer_file, selector, past_commit_point).await;
        }
        pair => pair,
    };
    check_platform(cfg!(unix) && prompts_supported())?;
    let Command::Pair {
        relay_origin,
        relay_token_file,
        identity_file,
        registry_file,
        signer_file,
        app_package,
        app_cert_sha256,
    } = command
    else {
        unreachable!()
    };
    check_origin(&relay_origin)?;
    let provider = Arc::new(load_token(&relay_token_file)?);
    const INVALID_REGISTRY: &str = "could not verify approved device registry";
    gentle_remote_registry_writer::load(&registry_file).map_err(|_| INVALID_REGISTRY)?;
    #[cfg(unix)]
    let (passphrase, restore_terminal) = pair_terminal::PairTerminalPrompt::new();
    #[cfg(unix)]
    let consent = LocalConsent(passphrase.clone());
    #[cfg(not(unix))]
    let (passphrase, consent) = (gentle_remote_host_signer::TerminalPrompt, LocalConsent());
    let signer = PassphraseSigner::open(&signer_file, Box::new(passphrase))
        .map_err(|_| "could not open registry signer")?;
    let start =
        StartCheck::run(&registry_file, &signer.public_key()).map_err(|error| match error {
            StartError::SignerKeyMismatch => "approved device registry does not match signer",
            _ => INVALID_REGISTRY,
        })?;
    let head = start.head;
    let verifier = Verifier::new(
        Box::new(HttpRevocationSource::new()?),
        Arc::new(SystemClock),
    );
    let mut pairing = PairSession::new(
        Arc::new(verifier),
        ExpectedApp {
            package_name: app_package,
            cert_digests: app_cert_sha256,
        },
        head.counter(),
        head.digest(),
    )?;
    let identity = HostIdentityStore::new(&identity_file)
        .load()
        .map_err(|_| "could not load host identity")?;
    let host = HostIdentity::from_keys(identity);
    let (session, offer, device) =
        pair_transport::begin(&relay_origin, &host, provider, &ControlConfig::default()).await?;
    pairing.set_relay_device(&device);
    let session = slot.insert(session);
    let (terminal, mut invites, deadline) = issue_offer(WallClock, offer, host.public_key())?;
    display_offer(deadline, move || {
        let mut out = io::stdout().lock();
        writeln!(out, "Registry key: {}", start.fingerprint)?;
        out.write_all(terminal.as_bytes())?;
        out.flush()
    })
    .await?;

    let (mut data, first) = pair_transport::attach(
        session,
        deadline,
        &device,
        pair_transport::HANDSHAKE_TIMEOUT,
    )
    .await?;
    pair_transport::with_live_control(session, async {
        tokio::time::timeout_at(
            deadline,
            pairing.attest(&mut data, first, &host, &mut invites),
        )
        .await
        .map_err(|_| pairing.failure_reason("pairing invite expired"))??;
        Ok::<_, &'static str>(())
    })
    .await?;
    let activated = pairing
        .activate(
            session,
            &mut data,
            registry_file,
            signer,
            consent,
            past_commit_point,
        )
        .await;
    drop(data);
    if let Err(error) = activated.as_ref()
        && !past_commit_point.get()
    {
        drop(slot.take());
        terminal_loss.set(Some(error));
        #[cfg(unix)]
        restore_terminal.disconnected().await;
    }
    let (counter, digest, replied, reconnect) = activated?;
    if let Some(control) = slot.take() {
        let _ = timeout(Duration::from_secs(2), control.shutdown()).await;
    }
    timeout(Duration::from_secs(2), pair_transport::display(move || {
        io::stdout().write_all(pairing_report(counter, &digest, replied, reconnect).as_bytes())
    })).await.ok().and_then(Result::ok)
        .ok_or("pairing committed but could not print registry head; check the registry before re-running pair")?;
    if !replied {
        return Err("pairing committed but activation reply delivery is uncertain; check the registry before re-running pair".into());
    }
    Ok(())
}

#[cfg(unix)]
async fn run_init(
    identity: PathBuf,
    signer: PathBuf,
    registry: PathBuf,
    mint_key: Option<PathBuf>,
    past_commit_point: &Cell<bool>,
) -> Result<(), String> {
    use gentle_remote_host::init::{Control, init_with};
    // Once the worker runs, an interrupt waits for it: it must stop at a step boundary and
    // clean up before the process exits.
    past_commit_point.set(true);
    let control = Control::default();
    let (prompt, restore) = pair_terminal::PairTerminalPrompt::new();
    let worker = tokio::task::spawn_blocking({
        let control = control.clone();
        let mint_key = mint_key.clone();
        move || {
            init_with(
                &identity,
                &signer,
                &registry,
                mint_key.as_deref(),
                Box::new(prompt),
                &control,
            )
        }
    });
    let created = supervise(worker, &control, restore, cancellation()).await?;
    write!(io::stdout(), "{}", created.report(mint_key.as_deref()))
        .map_err(|_| "init succeeded but could not print the result; the files were kept".into())
}

/// Confirm and sign on a worker thread so a signal can still stop the prompts. The worker
/// stops at the permit and waits for this task; once permitted, a signal waits for the commit.
#[cfg(unix)]
async fn run_revoke(
    registry: PathBuf,
    signer: PathBuf,
    selector: String,
    past_commit_point: &Cell<bool>,
) -> Result<(), String> {
    use tokio::sync::oneshot;
    let (prompt, _restore) = pair_terminal::PairTerminalPrompt::new();
    let (at_boundary, boundary) = oneshot::channel();
    let (permit, permitted) = oneshot::channel();
    let terminal = prompt.clone();
    let worker = tokio::task::spawn_blocking(move || {
        let confirm = |question: &str| {
            let tty = Path::new("/dev/tty");
            terminal
                .read_terminal(tty, format_args!("{question}"), false)
                .map(|line| is_yes(&line))
                .map_err(|_| PromptFailed)
        };
        let permit = move || at_boundary.send(()).is_ok() && permitted.blocking_recv().is_ok();
        revoke::revoke(
            &registry,
            &signer,
            &selector,
            prompt,
            confirm,
            permit,
            &mut io::stdout(),
        )
    });
    drive_revoke(worker, boundary, permit, past_commit_point).await
}

/// Grant the worker's permit when it reaches the commit boundary, then wait for it to finish.
/// Dropping this future before the permit drops the sender, so the worker's permit is refused
/// and nothing is written.
#[cfg(unix)]
async fn drive_revoke(
    mut worker: tokio::task::JoinHandle<Result<(), String>>,
    boundary: tokio::sync::oneshot::Receiver<()>,
    permit: tokio::sync::oneshot::Sender<()>,
    past_commit_point: &Cell<bool>,
) -> Result<(), String> {
    let early = tokio::select! {
        ready = boundary => {
            if ready.is_ok() {
                past_commit_point.set(true);
                let _ = permit.send(());
            }
            None
        }
        joined = &mut worker => Some(joined),
    };
    let joined = match early {
        Some(joined) => joined,
        None => worker.await,
    };
    joined.map_err(|_| "revoke failed: internal error".to_owned())?
}

#[cfg(all(test, unix))]
mod revoke_handoff {
    use super::*;
    use tokio::sync::oneshot;

    /// A worker that blocks on `gate`, then asks for the permit and writes `new` only if given.
    fn worker(
        path: PathBuf,
        gate: std::sync::mpsc::Receiver<()>,
        at_boundary: oneshot::Sender<()>,
        permitted: oneshot::Receiver<()>,
    ) -> tokio::task::JoinHandle<Result<(), String>> {
        tokio::task::spawn_blocking(move || {
            let _ = gate.recv();
            if at_boundary.send(()).is_ok() && permitted.blocking_recv().is_ok() {
                std::fs::write(&path, b"new").map_err(|e| e.to_string())
            } else {
                Err("not permitted".into())
            }
        })
    }

    #[tokio::test]
    async fn a_future_dropped_before_the_permit_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        std::fs::write(&path, b"old").unwrap();
        let (gate, held) = std::sync::mpsc::channel();
        let (at_boundary, boundary) = oneshot::channel();
        let (permit, permitted) = oneshot::channel();
        let handle = worker(path.clone(), held, at_boundary, permitted);
        let past = Cell::new(false);
        {
            let drive = drive_revoke(handle, boundary, permit, &past);
            tokio::pin!(drive);
            assert!(futures_util::poll!(&mut drive).is_pending());
        }
        gate.send(()).unwrap();
        // The worker is a blocking task: wait for it through the runtime's own shutdown by
        // yielding until the file would have changed, then check it did not.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!past.get());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }

    #[tokio::test]
    async fn a_permitted_commit_is_awaited_to_completion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry");
        std::fs::write(&path, b"old").unwrap();
        let (gate, held) = std::sync::mpsc::channel();
        let (at_boundary, boundary) = oneshot::channel();
        let (permit, permitted) = oneshot::channel();
        let handle = worker(path.clone(), held, at_boundary, permitted);
        gate.send(()).unwrap();
        let past = Cell::new(false);
        assert_eq!(drive_revoke(handle, boundary, permit, &past).await, Ok(()));
        assert!(past.get());
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }
}

#[cfg(not(unix))]
async fn run_revoke(_: PathBuf, _: PathBuf, _: String, _: &Cell<bool>) -> Result<(), String> {
    check_revoke_platform(false)
}

fn check_revoke_platform(supported: bool) -> Result<(), String> {
    if supported {
        return Ok(());
    }
    Err(
        "revoke is not supported on this platform yet; it needs the hidden passphrase prompt"
            .into(),
    )
}

/// Wait for the init worker. On `interrupt`, ask it to stop at its next step boundary, drop
/// `restore` (which cancels a pending hidden prompt) and wait for it to finish and clean up.
/// If the worker panicked, clean up from here.
#[cfg(unix)]
async fn supervise<R>(
    mut worker: tokio::task::JoinHandle<Result<gentle_remote_host::init::Created, String>>,
    control: &gentle_remote_host::init::Control,
    restore: R,
    interrupt: impl Future,
) -> Result<gentle_remote_host::init::Created, String> {
    tokio::pin!(interrupt);
    let joined = tokio::select! {
        joined = &mut worker => joined,
        _ = &mut interrupt => {
            control.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            drop(restore);
            worker.await
        }
    };
    joined.map_err(|_| format!("init failed: internal error; {}", control.cleanup()))?
}

#[cfg(all(test, unix))]
mod init_supervision {
    use super::*;
    use gentle_remote_host::init::{Control, init_with};
    use gentle_remote_host_signer::{PassphrasePrompt, SignError};
    use std::sync::{Arc, atomic::AtomicBool};

    /// Stands in for the terminal prompt: blocks until its guard is dropped.
    struct Blocked(Arc<AtomicBool>, std::sync::mpsc::Sender<()>);
    struct Guard(Arc<AtomicBool>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
    impl PassphrasePrompt for Blocked {
        fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
            // Tell the test the prompt is open; only then does the interrupt fire.
            let _ = self.1.send(());
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !self.0.load(std::sync::atomic::Ordering::SeqCst) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "prompt never released"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(SignError::Cancelled)
        }
    }

    #[tokio::test]
    async fn interrupt_stops_the_worker_unblocks_the_prompt_and_reports_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let released = Arc::new(AtomicBool::new(false));
        let control = Control::default();
        let (entered, prompt_open) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking({
            let (control, released, dir) =
                (control.clone(), released.clone(), dir.path().to_owned());
            move || {
                init_with(
                    &dir.join("id"),
                    &dir.join("signer"),
                    &dir.join("registry"),
                    Some(&dir.join("mint")),
                    Box::new(Blocked(released, entered)),
                    &control,
                )
            }
        });
        let interrupt = async move {
            let _ = tokio::task::spawn_blocking(move || prompt_open.recv()).await;
        };
        let result = timeout(
            Duration::from_secs(5),
            supervise(worker, &control, Guard(released), interrupt),
        )
        .await
        .expect("interrupt did not unblock the prompt");
        assert!(control.stop.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            result.unwrap_err(),
            "init failed: passphrase prompt cancelled; no files were created"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn a_worker_panic_runs_cleanup_from_the_parent() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("created");
        std::fs::write(&file, b"x").unwrap();
        let control = Control::default();
        control.created.lock().unwrap().push(file.clone());
        let worker = tokio::task::spawn_blocking(|| -> Result<_, String> { panic!("worker") });
        let result = supervise(worker, &control, (), std::future::pending::<()>()).await;
        assert_eq!(
            result.unwrap_err(),
            "init failed: internal error; the files it created were removed"
        );
        assert!(!file.exists());
    }
}

#[cfg(not(unix))]
async fn run_init(
    _: PathBuf,
    _: PathBuf,
    _: PathBuf,
    _: Option<PathBuf>,
    _: &Cell<bool>,
) -> Result<(), String> {
    check_init_platform(false)
}

fn check_init_platform(supported: bool) -> Result<(), String> {
    if supported {
        return Ok(());
    }
    Err("init is not supported on this platform yet; it needs the hidden passphrase prompt".into())
}

fn check_platform(supported: bool) -> Result<(), String> {
    if supported {
        return Ok(());
    }
    Err("pairing prompts are not supported on this platform yet".into())
}

// Writing the sealed reply proves only a local write, so never claim phone delivery.
fn pairing_report(
    counter: u64,
    digest: &str,
    replied: bool,
    reconnect: Result<bool, &str>,
) -> String {
    let head = format!("Committed registry head: {counter} {}\n", &digest[..12]);
    let sent =
        "Activation sent. Delivery is confirmed only when the phone shows its paired state.\n";
    // The registry commit stands; only the phone's reconnect is affected. `Ok(false)`: the
    // relay device record is written but its directory sync failed.
    let warning = match reconnect {
        Ok(true) => String::new(),
        Ok(false) => {
            "warning: relay device record written but not durable (directory sync failed)\n".into()
        }
        Err(cause) => format!(
            "activated; reconnect credential not installed ({cause}); pair the phone again after fixing the relay\n"
        ),
    };
    head + &warning + if replied { sent } else { "" }
}

/// Hidden prompts need the Linux or macOS VEOL disable value (rustix lacks _POSIX_VDISABLE).
fn prompts_supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

async fn report_error(message: String) -> ExitCode {
    let write = pair_transport::display(move || writeln!(io::stderr(), "{message}"));
    let _ = timeout(Duration::from_secs(2), write).await;
    ExitCode::FAILURE
}

async fn interrupted(
    past_commit_point: &Cell<bool>,
    signal: io::Result<()>,
    work: impl Future<Output = Result<(), String>>,
) -> Option<Result<(), String>> {
    if past_commit_point.get() {
        Some(work.await)
    } else {
        let unavailable = "could not listen for cancellation";
        signal.err().map(|_| Err(unavailable.into()))
    }
}

#[test]
fn lines_the_queue_refused_are_counted_and_reported_once_it_drains() {
    let (lines, rx) = Lines::with_capacity(2);
    for line in ["a", "b", "c", "d", "e"] {
        lines.print(line);
    }
    assert_eq!(lines.dropped.load(std::sync::atomic::Ordering::Relaxed), 3);
    let marker = lines.tx.clone();
    let dropped = lines.dropped.clone();
    let writer = std::thread::spawn(move || {
        let mut out = Vec::new();
        pump(&rx, &dropped, &mut out);
        (String::from_utf8(out).unwrap(), dropped)
    });
    marker.send(None).unwrap();
    let (written, dropped) = writer.join().unwrap();
    assert_eq!(
        written,
        "a\nb\nOutput dropped 3 lines (stdout was blocked)\n"
    );
    assert_eq!(dropped.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[test]
fn pairing_reports_activation_as_sent_not_confirmed() {
    let digest = "ab".repeat(32);
    assert_eq!(
        pairing_report(7, &digest, true, Ok(true)),
        "Committed registry head: 7 abababababab\nActivation sent. Delivery is confirmed only when the phone shows its paired state.\n"
    );
    assert_eq!(
        pairing_report(7, &digest, false, Ok(true)),
        "Committed registry head: 7 abababababab\n"
    );
    assert!(
        pairing_report(7, &digest, true, Ok(false))
            .contains("warning: relay device record written but not durable")
    );
    let without = pairing_report(
        7,
        &digest,
        true,
        Err("relay refused: invalid_direct_authorization"),
    );
    assert!(without.starts_with(
        "Committed registry head: 7 abababababab\nactivated; reconnect credential not installed (relay refused: invalid_direct_authorization); "
    ));
    assert!(without.ends_with(
        "Activation sent. Delivery is confirmed only when the phone shows its paired state.\n"
    ));
}

#[test]
fn unsupported_platforms_are_refused_with_the_same_message() {
    assert_eq!(check_platform(true), Ok(()));
    assert_eq!(
        check_platform(false),
        Err("pairing prompts are not supported on this platform yet".into())
    );
}

#[test]
fn unsupported_platforms_are_told_init_is_unsupported() {
    assert_eq!(check_init_platform(true), Ok(()));
    assert_eq!(
        check_init_platform(false),
        Err(
            "init is not supported on this platform yet; it needs the hidden passphrase prompt"
                .into()
        )
    );
}

#[test]
fn unsupported_platforms_are_told_revoke_is_unsupported() {
    assert_eq!(check_revoke_platform(true), Ok(()));
    assert_eq!(
        check_revoke_platform(false),
        Err(
            "revoke is not supported on this platform yet; it needs the hidden passphrase prompt"
                .into()
        )
    );
}

#[tokio::test]
async fn interrupt_only_abandons_work_before_the_permit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry");
    for authorized in [false, true] {
        std::fs::write(&path, b"old").unwrap();
        let past_commit_point = Cell::new(authorized);
        let work = async {
            tokio::task::yield_now().await;
            std::fs::write(&path, b"new").map_err(|e| e.to_string())
        };
        tokio::pin!(work);
        assert!(futures_util::poll!(&mut work).is_pending());
        let outcome = interrupted(&past_commit_point, Ok(()), work).await;
        assert_eq!(outcome, authorized.then_some(Ok(())));
        let expected = if authorized { b"new" } else { b"old" };
        assert_eq!(std::fs::read(&path).unwrap(), expected);
    }
}

async fn cancellation() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = term.recv() => Ok(()),
            _ = hangup.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut session = None;
    let interrupt = cancellation();
    tokio::pin!(interrupt);
    let past_commit_point = Cell::new(false);
    let stop = CancellationToken::new();
    let terminal_loss = Cell::new(None);
    let mut interrupt_consumed = false;
    let result = {
        let work = async {
            // Test the CLI's actual writer and signal loop without making a network connection.
            #[cfg(all(unix, debug_assertions, feature = "cli-test-transport"))]
            if let Some(mode) = std::env::var_os("GENTLE_REMOTE_TEST_BLOCKED_OFFER") {
                let ms = if mode == "timeout" { 100 } else { 30_000 };
                return display_offer(Instant::now() + Duration::from_millis(ms), || {
                    eprintln!("writing test offer");
                    io::stdout().lock().write_all(&vec![b'x'; 1 << 20])
                })
                .await;
            }
            run(
                Cli::parse().command,
                &mut session,
                &past_commit_point,
                &terminal_loss,
                &stop,
            )
            .await
        };
        tokio::pin!(work);
        tokio::select! {
            biased;
            signal = &mut interrupt => {
                interrupt_consumed = true;
                stop.cancel();
                if let Some(error) = terminal_loss.get() { Some(Err(error.into())) }
                else { interrupted(&past_commit_point, signal, work).await }
            },
            result = &mut work => Some(result),
        }
    };
    let Some(result) = result else {
        return pair_transport::cancel(session).await;
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            drop(session);
            if interrupt_consumed || past_commit_point.get() {
                return report_error(message).await;
            }
            tokio::select! {
                biased;
                _ = &mut interrupt => ExitCode::from(130),
                code = report_error(message) => code,
            }
        }
    }
}

#[cfg(all(test, unix))]
#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;

/// The wiring of `--allow-phone-input`, read the way a phone reads it: `host.info` features
/// through a real E2EE handshake on an in-memory channel.
#[cfg(all(test, unix))]
mod phone_input_wiring {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use futures_util::{SinkExt, StreamExt};
    use gentle_remote_e2ee::{
        Direction, Hello, HostKeys, Kind, Opener, Ready, Sealer, StaticHostKey, derive_session_keys,
    };
    use gentle_remote_host_signer::{Signer, SoftwareSigner};
    use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
    use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter};
    use serde_json::{Value, json};
    use tokio_tungstenite::{
        WebSocketStream,
        tungstenite::{Message, protocol::Role},
    };

    #[test]
    fn the_sources_exist_only_with_the_flag_and_an_agent_directory() {
        let dir = Path::new("/agent");
        assert!(phone_input(false, Some(dir)).unwrap().is_none());
        assert!(phone_input(false, None).unwrap().is_none());
        assert!(phone_input(true, Some(dir)).unwrap().is_some());
        assert_eq!(
            phone_input(true, None).err().as_deref(),
            Some("--allow-phone-input needs an agent directory; pass --agent-dir")
        );
    }

    async fn features(allow: bool) -> Value {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("registry");
        let signer = SoftwareSigner::generate();
        RegistryWriter::create(&registry, &signer, DeviceList::default()).unwrap();
        let key = connection_keys::signing_key(1);
        let device = Device::new(
            TrustedDevice {
                device_key: connection_keys::public_key(&key),
                approval_key: ApprovalKey::from_sec1(&SoftwareSigner::generate().public_key())
                    .unwrap(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new("phone").unwrap(),
                attestation_verified: true,
            },
            vec![],
        )
        .unwrap();
        RegistryWriter::open(&registry, &signer)
            .unwrap()
            .apply(Change::Pair(device))
            .unwrap();
        let host = Arc::new(HostIdentity::generate());
        let wired = phone_input(allow, Some(dir.path())).unwrap();
        let serve = open_serve(
            registry,
            host.clone(),
            Arc::new(NoAgentDir),
            Arc::new(NoFeeds),
            wired,
            |_| {},
        )
        .unwrap();

        let (a, b) = tokio::io::duplex(1 << 20);
        let (mut phone, mut host_side) = (
            WebSocketStream::from_raw_socket(a, Role::Client, None).await,
            WebSocketStream::from_raw_socket(b, Role::Server, None).await,
        );
        let mobile = StaticHostKey::from_secret(zeroize::Zeroizing::new([11; 32]));
        let host_pk = *host.public_key();
        let hello = json!({
            "type":"e2ee_hello", "v":2, "clientPublicKeyB64":STANDARD.encode(mobile.public_key()),
            "clientNonceB64":STANDARD.encode([22; 32]),
            "capabilities":{"framing":[2],"payloadKinds":["text","binary"]},
            "context":{"protocol":"orca-mobile-e2ee","initiator":"mobile","responder":"desktop",
                       "transport":"relay","relayHostId":host.relay_host_id()}
        })
        .to_string();
        phone.send(Message::text(hello.clone())).await.unwrap();
        let first = host_side.next().await.unwrap().unwrap();
        let slot = serve.try_slot().unwrap();
        let task = tokio::spawn({
            let serve = serve.clone();
            async move { serve.serve_connection(slot, first, host_side).await }
        });
        let ready = Ready::parse(&phone.next().await.unwrap().unwrap().into_data()).unwrap();
        let hello = Hello::parse(hello.as_bytes()).unwrap();
        ready.check_against(&hello, &host_pk).unwrap();
        let (keys, hash) =
            derive_session_keys(&mobile.shared_key(&host_pk).unwrap(), &hello, &ready);
        let mut seal = Sealer::new(
            keys.mobile_to_desktop(),
            keys.session_id(),
            Direction::MobileToDesktop,
        );
        let mut open = Opener::new(
            keys.desktop_to_mobile(),
            keys.session_id(),
            Direction::DesktopToMobile,
        );
        let proof = connection_keys::proof(&key, &hash);
        let spki = connection_keys::public_key(&key);
        let mut call = async |request: Value| {
            let frame = seal
                .seal(Kind::Binary, request.to_string().as_bytes())
                .unwrap();
            phone.send(Message::binary(frame)).await.unwrap();
            let frame = phone.next().await.unwrap().unwrap().into_data();
            serde_json::from_slice::<Value>(&open.open(Kind::Binary, &frame).unwrap()).unwrap()
        };
        let reply = call(json!({"proof":{
            "spki_der": STANDARD.encode(spki.as_bytes()), "proof_der": STANDARD.encode(proof)}}))
        .await;
        assert_eq!(reply, json!({"result":{"status":"authenticated"}}));
        let info = call(json!({"method":"host.info"})).await;
        task.abort();
        info["result"]["features"].clone()
    }

    #[tokio::test]
    async fn host_info_lists_prompts_and_approvals_only_with_the_flag() {
        assert_eq!(
            features(true).await,
            json!([
                "session.list",
                "session.subscribe",
                "session.prompt",
                "permission.respond"
            ])
        );
        assert_eq!(
            features(false).await,
            json!(["session.list", "session.subscribe"])
        );
    }
}
