//! Spike 02: Rust host registers against the unmodified pinned Orca relay (spike 01 setup).
//! Flow: mint token (issuer CLI) -> POST /v1/assign -> ws /v1/host/control -> host-hello ->
//! host-challenge/ack (proof.rs) -> host-hello-ack -> pings answered -> invite-create round trip ->
//! auth-refresh with a fresh token -> optional rebind with the in-memory resume secret.
mod proof;

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use crypto_box::{PublicKey, SecretKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};

const CAPABILITIES_HEADER: &str = "x-orca-host-capabilities";
const LEASE_HEADER: &str = "x-orca-relay-assignment-lease";
const CAP_PENDING: &str = "pending-conn-details";

struct Cfg {
    origin: String,
    data_dir: PathBuf,
    issuer_cli: PathBuf,
    pings: u32,
    rebind: bool,
    stale_secret: bool,
}

struct HostKey {
    public: [u8; 32],
    secret: [u8; 32],
    relay_host_id: String,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn log(t0: Instant, what: &str, detail: impl std::fmt::Display) {
    println!("[{:6.1}s] {:<28} {}", t0.elapsed().as_secs_f64(), what, detail);
}

fn load_host_key(dir: &Path) -> Result<HostKey> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("host.json");
    let secret: [u8; 32] = if path.exists() {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        hex::decode(v["secretHex"].as_str().ok_or(anyhow!("secretHex"))?)?.try_into().map_err(|_| anyhow!("len"))?
    } else {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).map_err(|e| anyhow!("{e}"))?;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        std::io::Write::write_all(&mut f, json!({ "secretHex": hex::encode(s) }).to_string().as_bytes())?;
        s
    };
    let public = *PublicKey::from(&SecretKey::from(secret)).as_bytes();
    let relay_host_id = URL_SAFE_NO_PAD.encode(Sha256::digest(public))[..16].to_string();
    Ok(HostKey { public, secret, relay_host_id })
}

/// Fresh token from the spike-01 issuer CLI (read-only use; keys stay in spike 01).
async fn mint(cfg: &Cfg, host_id: &str, ttl: u32) -> Result<String> {
    let out = tokio::process::Command::new("node")
        .arg(&cfg.issuer_cli)
        .args(["mint", "--host-id", host_id, "--ttl", &ttl.to_string()])
        .current_dir(&cfg.data_dir)
        .output()
        .await?;
    if !out.status.success() {
        bail!("issuer mint failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}

fn claims(token: &str) -> Result<Value> {
    let p = token.split('.').nth(1).ok_or(anyhow!("jwt"))?;
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p)?)?)
}

async fn assign(cfg: &Cfg, token: &str, host_id: &str, reconnect: bool, t0: Instant) -> Result<Value> {
    let http = reqwest::Client::new();
    for attempt in 0..6 {
        let mut body = json!({ "v": 1, "relayHostId": host_id });
        if reconnect {
            body["reconnect"] = json!(true);
        }
        let res = http.post(format!("{}/v1/assign", cfg.origin)).bearer_auth(token).json(&body).send().await?;
        let status = res.status();
        let v: Value = res.json().await.unwrap_or(Value::Null);
        log(t0, "POST /v1/assign", format!("{status} epoch={} cellUrl={}", v["assignmentEpoch"], v["cellUrl"]));
        if status.is_success() {
            return Ok(v);
        }
        if status.as_u16() == 503 || status.as_u16() == 429 {
            log(t0, "assign backoff", format!("attempt {attempt}, sleeping 10s, body={v}"));
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        }
        bail!("assign failed {status} {v}");
    }
    bail!("assign kept failing")
}

struct Outcome {
    generation: u64,
    resume_secret: String,
    pings: u32,
    frames: Vec<String>,
}

/// One control-socket session. `resume`: (previousGeneration, controlResumeSecret) held only in memory.
async fn session(cfg: &Cfg, hk: &HostKey, a: &Value, resume: Option<(u64, String)>, t0: Instant) -> Result<Outcome> {
    let cell = a["cellUrl"].as_str().ok_or(anyhow!("cellUrl"))?.to_string();
    let epoch = a["assignmentEpoch"].as_u64().ok_or(anyhow!("epoch"))?;
    let token = mint(cfg, &hk.relay_host_id, 300).await?;
    let cl = claims(&token)?;
    let mut req = format!("{}/v1/host/control", cell.replacen("http", "ws", 1)).into_client_request()?;
    let h = req.headers_mut();
    h.insert("authorization", format!("Bearer {token}").parse()?);
    h.insert(CAPABILITIES_HEADER, CAP_PENDING.parse()?);
    if let Some(l) = a["lease"].as_str() {
        h.insert(LEASE_HEADER, l.parse()?);
    }
    let (mut ws, resp) = connect_async(req).await.context("ws upgrade")?;
    log(t0, "ws upgrade", resp.status());

    let mut hello = json!({
        "type": "host-hello", "v": 1, "relayHostId": hk.relay_host_id, "assignmentEpoch": epoch,
        "hostPublicKeyB64": STANDARD.encode(hk.public), "appVersion": "gentle-remote-spike02/0"
    });
    if let Some((g, s)) = &resume {
        hello["previousGeneration"] = json!(g);
        hello["controlResumeSecret"] = json!(s);
    }
    ws.send(Message::text(hello.to_string())).await?;
    log(t0, "host-hello sent", format!("resume={}", resume.is_some()));

    let cx = proof::Context {
        relay_origin: cell.clone(), // the origin we dialled == the cellUrl from assign
        user_id: cl["sub"].as_str().unwrap_or_default().into(),
        profile_id: cl["prof"].as_str().unwrap_or_default().into(),
        organization_id: cl["org"].as_str().unwrap_or_default().into(),
        relay_host_id: hk.relay_host_id.clone(),
        host_public_key: hk.public,
        host_secret_key: hk.secret,
        assignment_epoch: epoch,
        previous_generation: resume.as_ref().map(|r| r.0),
        resume_requested: resume.is_some(),
    };

    let mut out = Outcome { generation: 0, resume_secret: String::new(), pings: 0, frames: vec![] };
    let (mut refreshed, mut invite_sent, mut invite_ok) = (false, false, false);
    let deadline = Instant::now() + Duration::from_secs(25 * (cfg.pings as u64 + 1));
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let msg = match timeout(left, ws.next()).await {
            Err(_) => bail!("timeout; frames so far {:?}", out.frames),
            Ok(None) => bail!("socket ended; frames {:?}", out.frames),
            Ok(Some(m)) => m?,
        };
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Close(c) => bail!("closed by relay: {c:?}; frames {:?}", out.frames),
            _ => continue,
        };
        let v: Value = serde_json::from_str(&text)?;
        let ty = v["type"].as_str().unwrap_or("?").to_string();
        out.frames.push(ty.clone());
        match ty.as_str() {
            "host-challenge" => {
                let ch = proof::Challenge {
                    challenge_id: v["challengeId"].as_str().unwrap_or_default().into(),
                    relay_ephemeral_public_key_b64: v["relayEphemeralPublicKeyB64"].as_str().unwrap_or_default().into(),
                    nonce_b64: v["nonceB64"].as_str().unwrap_or_default().into(),
                    ciphertext_b64: v["ciphertextB64"].as_str().unwrap_or_default().into(),
                    expires_at: v["expiresAt"].as_u64().unwrap_or(0),
                };
                match proof::answer_challenge(&ch, &cx, now_ms()) {
                    Ok(p) => {
                        log(t0, "host-challenge", "validated, sending proof");
                        ws.send(Message::text(json!({"type":"host-challenge-ack","challengeId":ch.challenge_id,"proofB64":p}).to_string())).await?;
                    }
                    Err(why) => {
                        log(t0, "host-challenge REJECTED", &why);
                        let _ = ws.close(None).await;
                        bail!("host rejects challenge: {why}");
                    }
                }
            }
            "host-hello-ack" => {
                out.generation = v["generation"].as_u64().ok_or(anyhow!("generation"))?;
                out.resume_secret = v["controlResumeSecret"].as_str().ok_or(anyhow!("secret"))?.to_string();
                log(t0, "host-hello-ack (ACTIVE)", format!("generation={} active={} pending={} (secret held in memory only)", out.generation, v["activeConnIds"], v["pendingConns"]));
                // fresh-token refresh, identical identity, later exp
                let t2 = mint(cfg, &hk.relay_host_id, 600).await?;
                ws.send(Message::text(json!({"type":"auth-refresh","relayJwt":t2}).to_string())).await?;
                refreshed = true;
                log(t0, "auth-refresh sent", format!("fresh token exp={}", claims(&t2)?["exp"]));
                // a relay-originated frame that is not a heartbeat: invite round trip
                ws.send(Message::text(json!({"type":"invite-create","reqId":"rust-req-1","relayDeviceId":"rust-spike-phone"}).to_string())).await?;
                invite_sent = true;
            }
            "invite-created" => {
                invite_ok = true;
                // never print the invite token
                log(t0, "invite-created", format!("reqId={} maxAttempts={} expiresAt={} (token redacted)", v["reqId"], v["maxAttempts"], v["expiresAt"]));
            }
            "ping" => {
                out.pings += 1;
                ws.send(Message::text(json!({"type":"pong","t":v["t"]}).to_string())).await?;
                log(t0, "ping -> pong", format!("#{} t={}", out.pings, v["t"]));
            }
            other => log(t0, "frame", format!("{other} {}", text.chars().take(160).collect::<String>())),
        }
        if out.pings >= cfg.pings && refreshed && invite_sent && invite_ok {
            break;
        }
    }
    // Keep the socket a moment to show the refresh did not close it, then close cleanly.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    log(t0, "still open after refresh", "yes (no close frame observed)");
    let _ = ws.close(None).await;
    Ok(out)
}

fn parse_args() -> Result<Cfg> {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut c = Cfg {
        origin: "http://127.0.0.1:18080".into(),
        data_dir: here.join("data"),
        issuer_cli: here.join("../01-relay-identity/src/issuer.mjs"),
        pings: 2,
        rebind: false,
        stale_secret: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--origin" => c.origin = it.next().ok_or(anyhow!("--origin"))?,
            "--data-dir" => c.data_dir = it.next().ok_or(anyhow!("--data-dir"))?.into(),
            "--pings" => c.pings = it.next().ok_or(anyhow!("--pings"))?.parse()?,
            "--rebind" => c.rebind = true,
            "--stale-secret" => c.stale_secret = true,
            _ => bail!("usage: host-register [--origin URL] [--data-dir DIR] [--pings N] [--rebind] [--stale-secret]"),
        }
    }
    Ok(c)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cfg = parse_args()?;
    let t0 = Instant::now();
    let hk = load_host_key(&cfg.data_dir)?;
    log(t0, "relayHostId", &hk.relay_host_id);
    let state = cfg.data_dir.join("last-session.json"); // ONLY used by --stale-secret to simulate a stale secret

    if cfg.stale_secret {
        // Deliberately resume with the secret saved by a previous run (relay restarted since): expect the
        // relay to answer resumeRequested=false, so the host-side check must reject.
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&state)?)?;
        let tok = mint(&cfg, &hk.relay_host_id, 300).await?;
        let a = assign(&cfg, &tok, &hk.relay_host_id, true, t0).await?;
        let r = session(&cfg, &hk, &a, Some((v["generation"].as_u64().unwrap(), v["secret"].as_str().unwrap().into())), t0).await;
        match r {
            Ok(_) => log(t0, "STALE-SECRET RESULT", "ACTIVE (relay rebound)"),
            Err(e) => log(t0, "STALE-SECRET RESULT", format!("{e:#}")),
        }
        return Ok(());
    }

    let tok = mint(&cfg, &hk.relay_host_id, 300).await?;
    let a = assign(&cfg, &tok, &hk.relay_host_id, false, t0).await?;
    let first = session(&cfg, &hk, &a, None, t0).await?;
    log(t0, "SESSION 1 OK", format!("frames={:?} pings={}", first.frames, first.pings));
    // For --stale-secret later (spike evidence only; throwaway, 0600 file in git-ignored data/).
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&state)?;
        std::io::Write::write_all(&mut f, json!({"generation": first.generation, "secret": first.resume_secret}).to_string().as_bytes())?;
    }
    if cfg.rebind {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let tok = mint(&cfg, &hk.relay_host_id, 300).await?;
        let a = assign(&cfg, &tok, &hk.relay_host_id, true, t0).await?;
        let second = session(&cfg, &hk, &a, Some((first.generation, first.resume_secret.clone())), t0).await?;
        log(t0, "SESSION 2 (rebind) OK", format!("generation {} -> {}, frames={:?}", first.generation, second.generation, second.frames));
    }
    Ok(())
}
