//! A fake Orca relay: HTTP `/v1/assign` (axum) and the control WebSocket (tokio-tungstenite) that
//! speaks the real hello / challenge / proof / ack handshake, so the client is tested against the
//! actual proof construction rather than canned bytes.
#![allow(dead_code)]
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{Json, Router, extract::State, http::HeaderMap, response::IntoResponse, routing::post};
use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey, aead::Aead};
use futures_util::{SinkExt, StreamExt};
use gentle_remote_relay::{
    TokenError, TokenIdentity, TokenProvider,
    proof::{TranscriptInput, build_challenge_plaintext, build_transcript, proof},
};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::broadcast};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::{CloseFrame, frame::coding::CloseCode},
    },
};

#[derive(Debug, Clone)]
pub enum Cmd {
    Text(String),
    Ping(u64),
    Close(u16),
    /// Drop the TCP connection without a close frame.
    Drop,
}

#[derive(Debug, Default, Clone)]
pub struct Conn {
    pub path: String,
    pub authorization: String,
    pub capabilities: String,
    pub lease: String,
    pub hello: Value,
    pub secret_sent_by_relay: String,
    /// The host rejected the challenge (closed instead of acking) or the proof was wrong.
    pub challenge_rejected: bool,
    pub active: bool,
    /// Frames received after the handshake.
    pub frames: Vec<Value>,
    pub close: Option<(u16, String)>,
}

#[derive(Debug, Clone)]
pub struct AssignReq {
    pub authorization: String,
    pub body: Value,
}

pub struct Config {
    /// Origin the relay claims in the transcript. `None` = the cell URL it is served on.
    pub relay_origin: Option<String>,
    pub accept_rebind: bool,
    /// `cellUrl` returned by `/v1/assign`. `None` = the cell URL this fake serves.
    pub assign_cell_url: Option<String>,
    /// Close the socket right after `host-hello-ack` (a session that flaps).
    pub drop_after_active: bool,
    /// With `drop_after_active`: only the first this many sessions are dropped (0 = all).
    pub drop_limit: u32,
    /// Never answer a hello that asks to rebind (neither refuse nor accept: the dialler times out).
    pub stall_rebind: bool,
}

pub struct State_ {
    pub cfg: Mutex<Config>,
    pub assign_script: Mutex<VecDeque<(u16, Option<u64>)>>,
    pub assigns: Mutex<Vec<AssignReq>>,
    pub conns: Mutex<Vec<Conn>>,
    generation: AtomicU32,
    /// The next n TCP connections to the cell are dropped before the WebSocket upgrade.
    pub refuse_next: AtomicU32,
    known: Mutex<Option<(u64, String)>>,
    cmd: broadcast::Sender<Cmd>,
    cell_url: String,
}

pub struct Fake {
    pub director: String,
    pub cell_url: String,
    pub state: Arc<State_>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

impl Fake {
    pub async fn start() -> Fake {
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let director = format!("http://{}", http.local_addr().unwrap());
        let cell_url = format!("http://{}", ws.local_addr().unwrap());
        let (cmd, _) = broadcast::channel(16);
        let state = Arc::new(State_ {
            cfg: Mutex::new(Config {
                relay_origin: None,
                accept_rebind: true,
                assign_cell_url: None,
                drop_after_active: false,
                drop_limit: 0,
                stall_rebind: false,
            }),
            assign_script: Mutex::default(),
            assigns: Mutex::default(),
            conns: Mutex::default(),
            generation: AtomicU32::new(0),
            refuse_next: AtomicU32::new(0),
            known: Mutex::new(None),
            cmd,
            cell_url: cell_url.clone(),
        });
        let app = Router::new()
            .route("/v1/assign", post(assign_handler))
            .with_state(Arc::clone(&state));
        tokio::spawn(async move { axum::serve(http, app).await });
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = ws.accept().await {
                let st = Arc::clone(&st);
                tokio::spawn(async move { serve_conn(tcp, st).await });
            }
        });
        Fake {
            director,
            cell_url,
            state,
        }
    }

    pub fn command(&self, c: Cmd) {
        self.state.cmd.send(c).unwrap();
    }

    pub fn conns(&self) -> Vec<Conn> {
        self.state.conns.lock().unwrap().clone()
    }

    pub fn assigns(&self) -> Vec<AssignReq> {
        self.state.assigns.lock().unwrap().clone()
    }

    pub fn script_assign(&self, s: &[(u16, Option<u64>)]) {
        self.state
            .assign_script
            .lock()
            .unwrap()
            .extend(s.iter().copied());
    }
}

/// Polls until `f` is true or panics after 5 s.
pub async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn assign_handler(
    State(st): State<Arc<State_>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    st.assigns.lock().unwrap().push(AssignReq {
        authorization: auth,
        body,
    });
    let (status, retry_after) = st
        .assign_script
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or((200, None));
    let mut h = HeaderMap::new();
    if let Some(r) = retry_after {
        h.insert("retry-after", r.to_string().parse().unwrap());
    }
    let status = axum::http::StatusCode::from_u16(status).unwrap();
    if status == 200 {
        let cell = st
            .cfg
            .lock()
            .unwrap()
            .assign_cell_url
            .clone()
            .unwrap_or_else(|| st.cell_url.clone());
        (
            status,
            h,
            Json(
                json!({ "v": 1, "cellUrl": cell, "assignmentEpoch": 7, "lease": "lease-secret-1" }),
            ),
        )
    } else {
        (status, h, Json(json!({ "error": "host-rate-limited" })))
    }
}

/// Atomically decrements a non-zero counter; true when it did.
fn take_one(c: &AtomicU32) -> bool {
    loop {
        let n = c.load(Ordering::SeqCst);
        if n == 0 {
            return false;
        }
        if c.compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return true;
        }
    }
}

async fn serve_conn(tcp: tokio::net::TcpStream, st: Arc<State_>) {
    if take_one(&st.refuse_next) {
        return; // dropped: the dialler sees a transport error
    }
    let mut conn = Conn::default();
    let captured = Arc::new(Mutex::new(Conn::default()));
    let cap = Arc::clone(&captured);
    let cb = move |req: &Request, resp: Response| {
        let h = |n: &str| {
            req.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        let mut c = cap.lock().unwrap();
        c.path = req.uri().path().to_owned();
        c.authorization = h("authorization");
        c.capabilities = h("x-orca-host-capabilities");
        c.lease = h("x-orca-relay-assignment-lease");
        Ok(resp)
    };
    let Ok(mut ws) = accept_hdr_async(tcp, cb).await else {
        return;
    };
    conn.path = captured.lock().unwrap().path.clone();
    conn.authorization = captured.lock().unwrap().authorization.clone();
    conn.capabilities = captured.lock().unwrap().capabilities.clone();
    conn.lease = captured.lock().unwrap().lease.clone();
    let mut cmds = st.cmd.subscribe();
    let idx = {
        let mut conns = st.conns.lock().unwrap();
        conns.push(conn.clone());
        conns.len() - 1
    };
    let update = |f: &dyn Fn(&mut Conn)| f(&mut st.conns.lock().unwrap()[idx]);

    let Some(Ok(Message::Text(t))) = ws.next().await else {
        return;
    };
    let hello: Value = serde_json::from_str(t.as_str()).unwrap();
    update(&|c| c.hello = hello.clone());
    if st.cfg.lock().unwrap().stall_rebind && hello.get("controlResumeSecret").is_some() {
        std::future::pending::<()>().await;
    }

    // Relay-side state: a rebind is honoured only if this "process" knows the secret.
    let (resume_requested, previous_generation) = {
        let known = st.known.lock().unwrap();
        let ok = st.cfg.lock().unwrap().accept_rebind
            && matches!((hello.get("controlResumeSecret").and_then(Value::as_str), hello.get("previousGeneration").and_then(Value::as_u64), &*known),
                (Some(s), Some(g), Some((kg, ks))) if s == ks && g == *kg);
        (
            ok,
            ok.then(|| hello["previousGeneration"].as_u64().unwrap()),
        )
    };

    let id = TokenIdentity::parse(
        conn.authorization
            .strip_prefix("Bearer ")
            .unwrap_or_default(),
    )
    .expect("bearer token");
    let host_pub: [u8; 32] = STANDARD
        .decode(hello["hostPublicKeyB64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let eph_secret = SecretKey::from([7u8; 32]);
    let nonce = [9u8; 24];
    let chal_secret = [5u8; 32];
    let issued = now_ms();
    let origin = st
        .cfg
        .lock()
        .unwrap()
        .relay_origin
        .clone()
        .unwrap_or_else(|| st.cell_url.clone());
    let challenge_id = format!("chal-{}", st.conns.lock().unwrap().len());
    let transcript = build_transcript(&TranscriptInput {
        relay_origin: &origin,
        relay_ephemeral_public_key: *eph_secret.public_key().as_bytes(),
        challenge_nonce: nonce,
        challenge_id: &challenge_id,
        issued_at: issued,
        expires_at: issued + 10_000,
        user_id: &id.sub,
        profile_id: &id.prof,
        organization_id: id.org.as_deref().unwrap_or_default(),
        relay_host_id: hello["relayHostId"].as_str().unwrap(),
        host_public_key: host_pub,
        assignment_epoch: hello["assignmentEpoch"].as_u64().unwrap(),
        previous_generation,
        resume_requested,
    });
    let sealed = SalsaBox::new(&PublicKey::from(host_pub), &eph_secret)
        .encrypt(
            Nonce::from_slice(&nonce),
            build_challenge_plaintext(&transcript, &chal_secret).as_slice(),
        )
        .unwrap();
    let challenge = json!({
        "type": "host-challenge", "challengeId": challenge_id,
        "relayEphemeralPublicKeyB64": STANDARD.encode(eph_secret.public_key().as_bytes()),
        "nonceB64": STANDARD.encode(nonce), "ciphertextB64": STANDARD.encode(sealed), "expiresAt": issued + 10_000,
    });
    ws.send(Message::text(challenge.to_string())).await.unwrap();

    match ws.next().await {
        Some(Ok(Message::Text(t))) => {
            let ack: Value = serde_json::from_str(t.as_str()).unwrap();
            let expected = STANDARD.encode(proof(&chal_secret, &transcript));
            if ack["type"] != "host-challenge-ack"
                || ack["challengeId"] != challenge_id
                || ack["proofB64"] != expected
            {
                update(&|c| c.challenge_rejected = true);
                let _ = ws
                    .close(Some(CloseFrame {
                        code: CloseCode::from(4401),
                        reason: "bad proof".into(),
                    }))
                    .await;
                return;
            }
        }
        _ => {
            update(&|c| c.challenge_rejected = true);
            return;
        }
    }

    let generation = u64::from(st.generation.fetch_add(1, Ordering::SeqCst)) + 1;
    let secret = URL_SAFE_NO_PAD.encode([generation as u8; 32]);
    *st.known.lock().unwrap() = Some((generation, secret.clone()));
    update(&|c| {
        c.active = true;
        c.secret_sent_by_relay = secret.clone();
    });
    let ack = json!({
        "type": "host-hello-ack", "v": 1, "generation": generation, "controlResumeSecret": secret,
        "leaseExpiresAt": now_ms() + 3_600_000, "activeConnIds": [], "pendingConns": [],
    });
    ws.send(Message::text(ack.to_string())).await.unwrap();
    {
        let cfg = st.cfg.lock().unwrap();
        if cfg.drop_after_active && (cfg.drop_limit == 0 || generation <= u64::from(cfg.drop_limit))
        {
            return;
        }
    }

    loop {
        tokio::select! {
            msg = ws.next() => match msg {
                Some(Ok(Message::Text(t))) => {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap();
                    update(&|c| c.frames.push(v.clone()));
                }
                Some(Ok(Message::Close(f))) => {
                    update(&|c| c.close = Some(f.as_ref().map_or((1005, String::new()), |f| (u16::from(f.code), f.reason.to_string()))));
                    let _ = ws.close(None).await;
                    return;
                }
                Some(Ok(_)) => {}
                _ => return,
            },
            cmd = cmds.recv() => match cmd {
                Ok(Cmd::Text(s)) => { let _ = ws.send(Message::text(s)).await; }
                Ok(Cmd::Ping(t)) => { let _ = ws.send(Message::text(json!({"type":"ping","t":t}).to_string())).await; }
                Ok(Cmd::Close(code)) => { let _ = ws.close(Some(CloseFrame { code: CloseCode::from(code), reason: "test".into() })).await; return; }
                Ok(Cmd::Drop) => return,
                Err(_) => return,
            }
        }
    }
}

/// Test token provider: unsigned JWT-shaped tokens (the client never verifies signatures).
pub struct TestProvider {
    pub ttl_secs: u64,
    pub calls: AtomicU32,
    /// Subject for the n-th call (1-based).
    pub sub_for: Box<dyn Fn(u32) -> String + Send + Sync>,
    pub fail_next: AtomicU32,
    /// The next n calls never return (a hung issuer).
    pub hang_next: AtomicU32,
}

impl TestProvider {
    pub fn new(ttl_secs: u64) -> Arc<Self> {
        Arc::new(Self {
            ttl_secs,
            calls: AtomicU32::new(0),
            sub_for: Box::new(|_| "user-1".into()),
            fail_next: AtomicU32::new(0),
            hang_next: AtomicU32::new(0),
        })
    }
    pub fn with_sub(ttl_secs: u64, f: impl Fn(u32) -> String + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            ttl_secs,
            calls: AtomicU32::new(0),
            sub_for: Box::new(f),
            fail_next: AtomicU32::new(0),
            hang_next: AtomicU32::new(0),
        })
    }
    pub fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TokenProvider for TestProvider {
    async fn token(&self) -> Result<String, TokenError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if take_one(&self.hang_next) {
            std::future::pending::<()>().await;
        }
        if self.fail_next.load(Ordering::SeqCst) > 0 {
            self.fail_next.fetch_sub(1, Ordering::SeqCst);
            return Err(TokenError("issuer unreachable".into()));
        }
        let exp = now_ms() / 1000 + self.ttl_secs;
        let payload = json!({ "sub": (self.sub_for)(n), "prof": "profile-1", "org": "org-1", "exp": exp, "n": n });
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        Ok(format!(
            "{}.{}.sig",
            enc(&json!({"alg":"ES256","kid":"k"})),
            enc(&payload)
        ))
    }
}
