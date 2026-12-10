//! Signed phone requests as `serve` verifies them (T39, PROTOCOL "Signed phone requests"). Slice
//! A is `session.prompt`; `permission.respond` follows in slice B.
//!
//! The connection is already authenticated, so the device's approval key is the one its registry
//! record holds. Each request is checked in the specified order, and no check reveals a later one
//! to a caller that fails an earlier one: schema and size, the `expires` window, the signature,
//! the idempotency key, then the live session (its epoch, revision and state), then the write.
//! The signature check is `gentle_remote_phone_request`'s, the same code the shared vectors pin.
//!
//! For a prompt `serve` is the verifier: the prompt goes to the session's Gentle Shell feed inbox
//! (ADR-0015), which the bridge never sees, so nothing re-verifies it. Approvals differ: the
//! bridge verifies those again on its own. Any process of the user can write the inbox, which the
//! ADR accepts as residual risk.
//!
//! Nothing here logs or formats the prompt text, a signature or a key. Replies are static.
use std::{
    collections::BTreeMap,
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use gentle_remote_pairing::ApprovalKey;
use gentle_remote_phone_request::{PromptFields, prompt_message, verify};
use gentle_remote_shell_client::{Limits, current_uid, inbox, open_session, session_socket_dir};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The signed prompt method. Provisional, like the rest of this wire.
pub const METHOD_SESSION_PROMPT: &str = "session.prompt";
/// How far ahead of the verifier's clock a prompt's `expires` may be (before the skew).
pub const PROMPT_WINDOW_SECS: u64 = 60;
/// The allowed clock skew either way.
pub const SKEW_SECS: u64 = 30;
/// Idempotency keys kept per (device, session); a full table refuses new keys.
pub const MAX_IDEM_KEYS: usize = 256;
/// Idempotency keys kept for one device over all its sessions, so a device cannot grow the table
/// by inventing session IDs (a bound on top of the specified per-session one).
pub const MAX_IDEM_KEYS_PER_DEVICE: usize = 1024;

const MAX_ID_BYTES: usize = 128;
const MAX_SIG_CHARS: usize = 200;
const IDEM_BYTES: std::ops::RangeInclusive<usize> = 16..=64;

/// The clock of the verifier, in Unix seconds.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;
pub type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

fn system_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What the bridge reports of a live session: the stream position and whether the agent is busy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionView {
    pub epoch: String,
    pub revision: u64,
    pub working: bool,
    pub question_open: bool,
}

/// Where a verified prompt is read from and written to. A seam, so `serve` is tested without
/// sockets or an agent directory.
pub trait Prompts: Send + Sync {
    /// The live session `session_id`, or `None` when there is none (or its bridge fails a check).
    fn view(&self, session_id: &str) -> Pending<'_, Option<SessionView>>;
    /// Writes the prompt. `action_id` is unique per (device, session, idem). `false` when the
    /// session would not take it (no inbox, not private, already written).
    fn send(&self, session_id: &str, action_id: &str, text: &str) -> Pending<'_, bool>;
}

/// The bridge sockets and feed inboxes of one agent directory.
pub struct BridgePrompts {
    agent_dir: PathBuf,
}

impl BridgePrompts {
    pub fn new(agent_dir: PathBuf) -> Self {
        Self { agent_dir }
    }
}

impl Prompts for BridgePrompts {
    fn view(&self, session_id: &str) -> Pending<'_, Option<SessionView>> {
        let session_id = session_id.to_owned();
        Box::pin(async move {
            // The same discovery and checks as `session.subscribe`: socket, secret, peer uid and
            // the ADR-0018 handshake. Only the hello is read.
            let client = open_session(
                &session_socket_dir(&self.agent_dir),
                &session_id,
                Limits::default(),
                current_uid(),
            )
            .await?;
            let hello = client.hello();
            Some(SessionView {
                epoch: hello.epoch.clone(),
                revision: hello.rev,
                working: hello.working,
                question_open: hello.question_open,
            })
        })
    }

    fn send(&self, session_id: &str, action_id: &str, text: &str) -> Pending<'_, bool> {
        let (agent_dir, session_id) = (self.agent_dir.clone(), session_id.to_owned());
        let (action_id, text) = (action_id.to_owned(), text.to_owned());
        Box::pin(async move {
            let now_ms = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis()),
            )
            .unwrap_or(0);
            tokio::task::spawn_blocking(move || {
                inbox::send_prompt(&agent_dir, &session_id, &action_id, &text, now_ms).is_ok()
            })
            .await
            .unwrap_or(false)
        })
    }
}

/// What a request is answered with. The wire form never carries a reason beyond `expired`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Accepted,
    Replayed,
    Conflict,
    Expired,
    Invalid,
    Unauthorized,
}

impl Outcome {
    fn value(self) -> Value {
        match self {
            Self::Accepted => json!({"result":{"status":"accepted"}}),
            Self::Replayed => json!({"result":{"status":"replayed"}}),
            Self::Conflict => json!({"error":"conflict"}),
            Self::Expired => json!({"error":"conflict","reason":"expired"}),
            Self::Invalid => json!({"error":"invalid"}),
            Self::Unauthorized => json!({"error":"unauthorized"}),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PromptParams {
    session_id: String,
    epoch: String,
    revision: u64,
    text: String,
    idem: String,
    expires: u64,
    sig: String,
}

struct Prompt {
    params: PromptParams,
    sig: Vec<u8>,
}

/// Schema and size: the request has exactly its fields, each within its bounds.
fn parse(params: &Value) -> Option<Prompt> {
    let params = PromptParams::deserialize(params).ok()?;
    let bounded = |s: &str| (1..=MAX_ID_BYTES).contains(&s.len());
    if !bounded(&params.session_id)
        || !bounded(&params.epoch)
        || !inbox::prompt_text_ok(&params.text)
        || !IDEM_BYTES.contains(&params.idem.len())
        || !params.idem.bytes().all(|b| (0x20..=0x7e).contains(&b))
        || params.sig.is_empty()
        || params.sig.len() > MAX_SIG_CHARS
    {
        return None;
    }
    // Canonical padded Base64: what decodes must encode back to the same text.
    let sig = STANDARD.decode(&params.sig).ok()?;
    (STANDARD.encode(&sig) == params.sig).then_some(Prompt { params, sig })
}

/// The 91-byte canonical SPKI of a registered approval key (the 26-byte `prime256v1` header,
/// then the 65-byte uncompressed point).
fn spki(key: &ApprovalKey) -> Vec<u8> {
    const HEADER: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut der = HEADER.to_vec();
    der.extend_from_slice(key.as_bytes());
    der
}

/// The idempotency keys, per device and session, each with the second until which it is kept.
#[derive(Default)]
struct Idem {
    devices: BTreeMap<[u8; 65], BTreeMap<String, BTreeMap<String, u64>>>,
}

enum Reserved {
    Fresh,
    Replay,
    Full,
}

impl Idem {
    /// Forgets every key whose time has passed, and the maps it leaves empty.
    fn sweep(&mut self, now: u64) {
        self.devices.retain(|_, sessions| {
            sessions.retain(|_, keys| {
                keys.retain(|_, until| *until >= now);
                !keys.is_empty()
            });
            !sessions.is_empty()
        });
    }

    fn reserve(
        &mut self,
        device: [u8; 65],
        session: &str,
        idem: &str,
        until: u64,
        now: u64,
    ) -> Reserved {
        self.sweep(now);
        let sessions = self.devices.entry(device).or_default();
        if sessions
            .get(session)
            .is_some_and(|keys| keys.contains_key(idem))
        {
            return Reserved::Replay;
        }
        let total: usize = sessions.values().map(BTreeMap::len).sum();
        let in_session = sessions.get(session).map_or(0, BTreeMap::len);
        if in_session >= MAX_IDEM_KEYS || total >= MAX_IDEM_KEYS_PER_DEVICE {
            return Reserved::Full;
        }
        sessions
            .entry(session.to_owned())
            .or_default()
            .insert(idem.to_owned(), until);
        Reserved::Fresh
    }

    fn release(&mut self, device: &[u8; 65], session: &str, idem: &str) {
        if let Some(sessions) = self.devices.get_mut(device) {
            if let Some(keys) = sessions.get_mut(session) {
                keys.remove(idem);
                if keys.is_empty() {
                    sessions.remove(session);
                }
            }
            if sessions.is_empty() {
                self.devices.remove(device);
            }
        }
    }
}

/// A reserved key that is given back unless the prompt was written, including when the request
/// is dropped half way (the phone left, or the device was removed).
struct Reservation<'a> {
    requests: &'a Requests,
    device: [u8; 65],
    session: &'a str,
    idem: &'a str,
    keep: bool,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if !self.keep {
            self.requests
                .table()
                .release(&self.device, self.session, self.idem);
        }
    }
}

/// The signed requests of one `serve`: the host key the phones pinned, the idempotency table and
/// the session source.
pub struct Requests {
    host_fingerprint: [u8; 32],
    prompts: Arc<dyn Prompts>,
    clock: Clock,
    idem: Mutex<Idem>,
}

impl Requests {
    /// `host_fingerprint` is the SHA-256 of the host identity public key, the key the phone pinned
    /// at pairing and put into every signed message.
    pub fn new(host_fingerprint: [u8; 32], prompts: Arc<dyn Prompts>) -> Self {
        Self {
            host_fingerprint,
            prompts,
            clock: Arc::new(system_clock),
            idem: Mutex::new(Idem::default()),
        }
    }

    /// Replaces the clock (tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    fn table(&self) -> MutexGuard<'_, Idem> {
        self.idem.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers a `session.prompt` from the device whose registered approval key is `approval`.
    pub async fn prompt(&self, approval: &ApprovalKey, params: &Value) -> Value {
        self.prompt_outcome(approval, params).await.value()
    }

    async fn prompt_outcome(&self, approval: &ApprovalKey, params: &Value) -> Outcome {
        let Some(Prompt { params, sig }) = parse(params) else {
            return Outcome::Invalid;
        };
        let now = (self.clock)();
        // `now - skew <= expires <= now + window + skew`; a far-future expiry is refused so a
        // signer cannot choose its own validity.
        if params.expires.saturating_add(SKEW_SECS) < now
            || params.expires > now.saturating_add(PROMPT_WINDOW_SECS + SKEW_SECS)
        {
            return Outcome::Expired;
        }
        let message = prompt_message(&PromptFields {
            host_fingerprint: &self.host_fingerprint,
            session_id: &params.session_id,
            epoch: &params.epoch,
            revision: params.revision,
            text: &params.text,
            expires: params.expires,
            idem: &params.idem,
        });
        if verify(&message, &spki(approval), &sig).is_err() {
            return Outcome::Unauthorized;
        }
        // Only a verified request reaches the table.
        let device = *approval.as_bytes();
        let until = params.expires.saturating_add(SKEW_SECS);
        match self
            .table()
            .reserve(device, &params.session_id, &params.idem, until, now)
        {
            Reserved::Fresh => {}
            Reserved::Replay => return Outcome::Replayed,
            Reserved::Full => return Outcome::Conflict,
        }
        let mut reservation = Reservation {
            requests: self,
            device,
            session: &params.session_id,
            idem: &params.idem,
            keep: false,
        };
        let outcome = self.deliver(approval, &params).await;
        reservation.keep = outcome == Outcome::Accepted;
        outcome
    }

    /// The session and the write, for a request whose signature and key are in order.
    async fn deliver(&self, approval: &ApprovalKey, params: &PromptParams) -> Outcome {
        let Some(view) = self.prompts.view(&params.session_id).await else {
            return Outcome::Invalid;
        };
        if view.epoch != params.epoch {
            return Outcome::Conflict;
        }
        if params.revision > view.revision {
            return Outcome::Invalid;
        }
        // TODO(lane E): the bridge's hello will carry `idleRev`, the revision at which the session
        // last became idle. Then a prompt is stale when `revision < idleRev`, and a working
        // session can take a steering prompt. Until then any revision up to the current one is
        // accepted, but only while the agent is idle and no question is open.
        if view.working || view.question_open {
            return Outcome::Conflict;
        }
        let action = action_id(approval, &params.session_id, &params.idem);
        if self
            .prompts
            .send(&params.session_id, &action, &params.text)
            .await
        {
            Outcome::Accepted
        } else {
            Outcome::Conflict
        }
    }
}

/// The name of the action file: 32 hex characters of the SHA-256 of the device key, session and
/// idem, so the same request names the same file and a second write of it cannot add another.
fn action_id(approval: &ApprovalKey, session_id: &str, idem: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"gentle-remote/v1/prompt-action\0");
    hash.update(approval.as_bytes());
    hash.update([0]);
    hash.update(session_id.as_bytes());
    hash.update([0]);
    hash.update(idem.as_bytes());
    hash.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        time::Duration,
    };

    use base64::{Engine, engine::general_purpose::STANDARD};
    use gentle_remote_phone_request::{PromptFields, prompt_message};
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const HOST_FP: [u8; 32] = [0xab; 32];

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../docs/vectors/phone-requests.json")).unwrap()
    }

    fn signing_key() -> SigningKey {
        let private = hex::decode(vectors()["key"]["private"].as_str().unwrap()).unwrap();
        SigningKey::from_slice(&private).unwrap()
    }

    fn spki() -> Vec<u8> {
        hex::decode(vectors()["key"]["spki"].as_str().unwrap()).unwrap()
    }

    fn approval_of(spki: &[u8]) -> ApprovalKey {
        ApprovalKey::from_sec1(&spki[spki.len() - 65..]).unwrap()
    }

    fn approval() -> ApprovalKey {
        approval_of(&spki())
    }

    /// The fields of a request, signed by the vector key for the vector host.
    #[derive(Clone)]
    struct Req {
        session_id: String,
        epoch: String,
        revision: u64,
        text: String,
        expires: u64,
        idem: String,
    }

    impl Req {
        fn new(idem: &str) -> Self {
            Self {
                session_id: "sess-1".into(),
                epoch: "epoch-a".into(),
                revision: 42,
                text: "Run the tests, please.".into(),
                expires: NOW + 60,
                idem: idem.into(),
            }
        }

        fn sig(&self) -> String {
            let message = prompt_message(&PromptFields {
                host_fingerprint: &HOST_FP,
                session_id: &self.session_id,
                epoch: &self.epoch,
                revision: self.revision,
                text: &self.text,
                expires: self.expires,
                idem: &self.idem,
            });
            let sig: Signature = signing_key().sign(&message);
            STANDARD.encode(sig.normalize_s().to_der().as_bytes())
        }

        fn params(&self) -> Value {
            json!({"session_id": self.session_id, "epoch": self.epoch,
                   "revision": self.revision, "text": self.text, "idem": self.idem,
                   "expires": self.expires, "sig": self.sig()})
        }
    }

    struct Fake {
        view: Mutex<Option<SessionView>>,
        sent: Mutex<Vec<(String, String, String)>>,
        send_ok: AtomicBool,
        hang: AtomicBool,
        views: AtomicUsize,
    }

    impl Fake {
        fn idle() -> Arc<Self> {
            Arc::new(Self {
                view: Mutex::new(Some(SessionView {
                    epoch: "epoch-a".into(),
                    revision: 42,
                    working: false,
                    question_open: false,
                })),
                sent: Mutex::new(Vec::new()),
                send_ok: AtomicBool::new(true),
                hang: AtomicBool::new(false),
                views: AtomicUsize::new(0),
            })
        }

        fn set(&self, f: impl FnOnce(&mut SessionView)) {
            f(self.view.lock().unwrap().as_mut().unwrap());
        }

        fn sent(&self) -> Vec<(String, String, String)> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl Prompts for Fake {
        fn view(&self, _session_id: &str) -> Pending<'_, Option<SessionView>> {
            self.views.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(self.view.lock().unwrap().clone()))
        }

        fn send(&self, session_id: &str, action_id: &str, text: &str) -> Pending<'_, bool> {
            let call = (session_id.to_owned(), action_id.to_owned(), text.to_owned());
            Box::pin(async move {
                if self.hang.load(Ordering::SeqCst) {
                    std::future::pending::<()>().await;
                }
                if !self.send_ok.load(Ordering::SeqCst) {
                    return false;
                }
                self.sent.lock().unwrap().push(call);
                true
            })
        }
    }

    fn rig() -> (Requests, Arc<Fake>, Arc<AtomicU64>) {
        let fake = Fake::idle();
        let time = Arc::new(AtomicU64::new(NOW));
        let clock = time.clone();
        let requests = Requests::new(HOST_FP, fake.clone())
            .with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        (requests, fake, time)
    }

    async fn call(requests: &Requests, params: &Value) -> Value {
        requests.prompt(&approval(), params).await
    }

    fn accepted() -> Value {
        json!({"result":{"status":"accepted"}})
    }

    fn replayed() -> Value {
        json!({"result":{"status":"replayed"}})
    }

    fn conflict() -> Value {
        json!({"error":"conflict"})
    }

    fn expired() -> Value {
        json!({"error":"conflict","reason":"expired"})
    }

    fn invalid() -> Value {
        json!({"error":"invalid"})
    }

    fn unauthorized() -> Value {
        json!({"error":"unauthorized"})
    }

    // ---- the shared vectors, through the same verify path serve uses ----

    #[tokio::test]
    async fn the_shared_valid_prompt_vectors_are_accepted_with_the_exact_fields() {
        let v = vectors();
        let mut seen = 0;
        for case in v["valid"].as_array().unwrap() {
            if case["method"] != "session.prompt" {
                continue;
            }
            let (requests, fake, _) = rig();
            let sig = hex::decode(case["signature"].as_str().unwrap()).unwrap();
            let mut params = case["input"].clone();
            params["sig"] = json!(STANDARD.encode(sig));
            assert_eq!(
                call(&requests, &params).await,
                accepted(),
                "{}",
                case["name"]
            );
            let sent = fake.sent();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, "sess-1");
            assert_eq!(sent[0].2, case["input"]["text"].as_str().unwrap());
            seen += 1;
        }
        assert_eq!(seen, 2);
    }

    #[tokio::test]
    async fn every_negative_vector_signature_is_unauthorized_and_stores_nothing() {
        let v = vectors();
        let valid = &v["valid"][0];
        assert_eq!(valid["method"], "session.prompt");
        let mut checked = 0;
        for n in v["negative_signatures"].as_array().unwrap() {
            // Only the entries made over the valid prompt message can be replayed as-is; the
            // tampered-message entries are covered by the field tests below.
            // A key that is not a canonical SPKI cannot come from the registry, whose keys
            // `serve` encodes itself, so those entries do not apply here.
            if n["message"] != valid["message"] || n["error"] == "BadKey" {
                continue;
            }
            let (requests, fake, _) = rig();
            let mut params = valid["input"].clone();
            params["sig"] =
                json!(STANDARD.encode(hex::decode(n["signature"].as_str().unwrap()).unwrap()));
            // `wrong key` is the genuine signature checked against another device's key.
            let device = approval_of(&hex::decode(n["spki"].as_str().unwrap()).unwrap());
            assert_eq!(
                requests.prompt(&device, &params).await,
                unauthorized(),
                "{}",
                n["name"]
            );
            checked += 1;
            assert!(fake.sent().is_empty(), "{}", n["name"]);
            // The key was not stored: the genuine request still goes through.
            let mut genuine = valid["input"].clone();
            genuine["sig"] =
                json!(STANDARD.encode(hex::decode(valid["signature"].as_str().unwrap()).unwrap()));
            assert_eq!(call(&requests, &genuine).await, accepted(), "{}", n["name"]);
        }
        // wrong key, high S, raw r||s and the three malformed DER forms.
        assert_eq!(checked, 6);
    }

    #[tokio::test]
    async fn a_field_changed_after_signing_or_another_host_is_unauthorized() {
        let base = Req::new("idem-prompt-000001");
        let signed = base.params();
        for (name, field, value) in [
            ("text", "text", json!("Delete everything.")),
            ("revision", "revision", json!(41)),
            ("expiry", "expires", json!(NOW + 61)),
            ("session", "session_id", json!("sess-2")),
            ("epoch", "epoch", json!("epoch-b")),
            ("idem", "idem", json!("idem-prompt-000009")),
        ] {
            let (requests, fake, _) = rig();
            let mut params = signed.clone();
            params[field] = value;
            assert_eq!(call(&requests, &params).await, unauthorized(), "{name}");
            assert!(fake.sent().is_empty(), "{name}");
        }
        // The same request for a host that pinned another key.
        let fake = Fake::idle();
        let other = Requests::new([0xcd; 32], fake.clone()).with_clock(Arc::new(|| NOW));
        assert_eq!(call(&other, &signed).await, unauthorized());
        // A device whose registered key is not the signing key.
        let (requests, fake, _) = rig();
        let stranger = approval_of(&{
            let mut s = spki();
            let last = s.len() - 1;
            s[last] ^= 1;
            s
        });
        assert_eq!(requests.prompt(&stranger, &signed).await, unauthorized());
        assert!(fake.sent().is_empty());
    }

    // ---- order of checks ----

    #[tokio::test]
    async fn checks_run_in_the_specified_order() {
        let (requests, fake, _) = rig();
        // Schema first: a bad idem wins over an expired window and a bad signature.
        let mut bad = Req::new("short");
        bad.expires = NOW - 500;
        let mut params = bad.params();
        params["sig"] = json!(STANDARD.encode([0u8; 8]));
        assert_eq!(call(&requests, &params).await, invalid());
        // Then the window, before the signature.
        let mut late = Req::new("idem-prompt-000001");
        late.expires = NOW - 500;
        let mut params = late.params();
        params["sig"] = json!(STANDARD.encode([0u8; 8]));
        assert_eq!(call(&requests, &params).await, expired());
        // Then the signature, before the session is looked at.
        let mut params = Req::new("idem-prompt-000001").params();
        params["text"] = json!("changed");
        assert_eq!(call(&requests, &params).await, unauthorized());
        assert_eq!(fake.views.load(Ordering::SeqCst), 0);
        assert!(fake.sent().is_empty());
    }

    #[tokio::test]
    async fn the_expiry_window_is_the_signed_one_with_thirty_seconds_of_skew() {
        for (offset, ok) in [
            (-30_i64, true),
            (-31, false),
            (90, true),
            (91, false),
            (60, true),
        ] {
            let (requests, fake, _) = rig();
            let mut req = Req::new("idem-prompt-000001");
            req.expires = NOW.checked_add_signed(offset).unwrap();
            let reply = call(&requests, &req.params()).await;
            assert_eq!(reply, if ok { accepted() } else { expired() }, "{offset}");
            assert_eq!(fake.sent().len(), usize::from(ok), "{offset}");
        }
    }

    // ---- schema and size ----

    #[tokio::test]
    async fn a_malformed_request_is_invalid_and_nothing_is_written() {
        let good = Req::new("idem-prompt-000001").params();
        let mut cases: Vec<(&str, Value)> = Vec::new();
        let mut add = |name, f: &dyn Fn(&mut Value)| {
            let mut p = good.clone();
            f(&mut p);
            cases.push((name, p));
        };
        add("unknown field", &|p| p["extra"] = json!(1));
        add("missing sig", &|p| {
            p.as_object_mut().unwrap().remove("sig");
        });
        add("missing text", &|p| {
            p.as_object_mut().unwrap().remove("text");
        });
        add("params not an object", &|p| *p = json!([1]));
        add("revision as text", &|p| p["revision"] = json!("42"));
        add("revision a float", &|p| p["revision"] = json!(42.5));
        add("revision negative", &|p| p["revision"] = json!(-1));
        add("expires negative", &|p| p["expires"] = json!(-1));
        add("empty session", &|p| p["session_id"] = json!(""));
        add("long session", &|p| {
            p["session_id"] = json!("s".repeat(129))
        });
        add("empty epoch", &|p| p["epoch"] = json!(""));
        add("long epoch", &|p| p["epoch"] = json!("e".repeat(129)));
        add("empty text", &|p| p["text"] = json!(""));
        add("blank text", &|p| p["text"] = json!(" \n\t "));
        add("carriage return", &|p| p["text"] = json!("a\r\nb"));
        add("control character", &|p| p["text"] = json!("a\u{7}b"));
        add("long text", &|p| p["text"] = json!("a".repeat(4001)));
        add("short idem", &|p| p["idem"] = json!("a".repeat(15)));
        add("long idem", &|p| p["idem"] = json!("a".repeat(65)));
        add("idem not ascii", &|p| p["idem"] = json!("é".repeat(16)));
        add("idem control", &|p| {
            p["idem"] = json!("a".repeat(15) + "\n")
        });
        add("sig not base64", &|p| p["sig"] = json!("!!!"));
        add("sig with extra padding", &|p| {
            let sig = format!("{}=", p["sig"].as_str().unwrap());
            p["sig"] = json!(sig);
        });
        add("sig huge", &|p| p["sig"] = json!("A".repeat(1000)));
        add("sig empty", &|p| p["sig"] = json!(""));
        for (name, params) in cases {
            let (requests, fake, _) = rig();
            assert_eq!(call(&requests, &params).await, invalid(), "{name}");
            assert!(fake.sent().is_empty(), "{name}");
            assert_eq!(fake.views.load(Ordering::SeqCst), 0, "{name}");
        }
        // Edges that are fine: tab and line feed, 4000 bytes, 16 and 64 character keys.
        let (requests, fake, _) = rig();
        let mut req = Req::new(&"i".repeat(64));
        req.text = format!("a\tb\nc{}", "d".repeat(3995));
        assert_eq!(req.text.len(), 4000);
        assert_eq!(call(&requests, &req.params()).await, accepted());
        assert_eq!(fake.sent()[0].2, req.text);
        assert_eq!(
            call(&requests, &Req::new(&"i".repeat(16)).params()).await,
            accepted()
        );
    }

    // ---- idempotency ----

    #[tokio::test]
    async fn the_same_idem_is_replayed_once_and_writes_nothing_more() {
        let (requests, fake, _) = rig();
        let params = Req::new("idem-prompt-000001").params();
        assert_eq!(call(&requests, &params).await, accepted());
        assert_eq!(call(&requests, &params).await, replayed());
        assert_eq!(fake.sent().len(), 1);
        // Another session, or another device, has its own table.
        let mut other = Req::new("idem-prompt-000001");
        other.session_id = "sess-2".into();
        assert_eq!(call(&requests, &other.params()).await, accepted());
        let stranger = approval_of(&{
            let mut s = spki();
            let last = s.len() - 1;
            s[last] ^= 1;
            s
        });
        // (Its signature does not verify, so it is refused; the table of the real device is
        // untouched by it.)
        assert_eq!(requests.prompt(&stranger, &params).await, unauthorized());
        assert_eq!(call(&requests, &params).await, replayed());
        assert_eq!(fake.sent().len(), 2);
    }

    #[tokio::test]
    async fn a_full_table_refuses_new_keys_without_forgetting_a_live_one() {
        let (requests, fake, _) = rig();
        for n in 0..MAX_IDEM_KEYS {
            let req = Req::new(&format!("idem-fill-{n:08}"));
            assert_eq!(call(&requests, &req.params()).await, accepted(), "{n}");
        }
        let extra = Req::new("idem-extra-00000001").params();
        assert_eq!(call(&requests, &extra).await, conflict());
        assert_eq!(fake.sent().len(), MAX_IDEM_KEYS);
        // The first key is still remembered.
        let first = Req::new("idem-fill-00000000").params();
        assert_eq!(call(&requests, &first).await, replayed());
        // Another session of the same device is not affected by this session's table.
        let mut other = Req::new("idem-extra-00000001");
        other.session_id = "sess-2".into();
        assert_eq!(call(&requests, &other.params()).await, accepted());
    }

    #[tokio::test]
    async fn one_device_cannot_grow_the_table_without_bound_through_many_sessions() {
        let (requests, _fake, _) = rig();
        for n in 0..MAX_IDEM_KEYS_PER_DEVICE {
            let mut req = Req::new("idem-prompt-000001");
            req.session_id = format!("sess-{n}");
            assert_eq!(call(&requests, &req.params()).await, accepted(), "{n}");
        }
        let mut req = Req::new("idem-prompt-000001");
        req.session_id = "one-too-many".into();
        assert_eq!(call(&requests, &req.params()).await, conflict());
    }

    #[tokio::test]
    async fn a_key_is_forgotten_once_its_expiry_and_the_skew_have_passed() {
        let (requests, fake, time) = rig();
        let params = Req::new("idem-prompt-000001").params();
        assert_eq!(call(&requests, &params).await, accepted());
        // expires = NOW + 60: remembered until NOW + 90 inclusive.
        time.store(NOW + 90, Ordering::SeqCst);
        assert_eq!(call(&requests, &params).await, replayed());
        // Past it, the same request is out of its window anyway; a fresh one is accepted and the
        // table no longer holds the old key.
        time.store(NOW + 91, Ordering::SeqCst);
        assert_eq!(call(&requests, &params).await, expired());
        let mut fresh = Req::new("idem-prompt-000001");
        fresh.expires = NOW + 91 + 60;
        assert_eq!(call(&requests, &fresh.params()).await, accepted());
        assert_eq!(fake.sent().len(), 2);
    }

    #[tokio::test]
    async fn swept_keys_free_a_full_table() {
        let (requests, _fake, time) = rig();
        for n in 0..MAX_IDEM_KEYS {
            let req = Req::new(&format!("idem-fill-{n:08}"));
            assert_eq!(call(&requests, &req.params()).await, accepted());
        }
        time.store(NOW + 91, Ordering::SeqCst);
        let mut fresh = Req::new("idem-extra-00000001");
        fresh.expires = NOW + 91 + 60;
        assert_eq!(call(&requests, &fresh.params()).await, accepted());
    }

    // ---- the session ----

    #[tokio::test]
    async fn a_session_that_is_not_live_is_invalid() {
        let (requests, fake, _) = rig();
        *fake.view.lock().unwrap() = None;
        let params = Req::new("idem-prompt-000001").params();
        assert_eq!(call(&requests, &params).await, invalid());
        // The key is not kept: once the session is live the same request is accepted.
        fake.set_live();
        assert_eq!(call(&requests, &params).await, accepted());
    }

    impl Fake {
        fn set_live(&self) {
            *self.view.lock().unwrap() = Some(SessionView {
                epoch: "epoch-a".into(),
                revision: 42,
                working: false,
                question_open: false,
            });
        }
    }

    #[tokio::test]
    async fn another_epoch_is_a_conflict_and_a_future_revision_is_invalid() {
        let (requests, fake, _) = rig();
        fake.set(|v| v.epoch = "epoch-b".into());
        let params = Req::new("idem-prompt-000001").params();
        assert_eq!(call(&requests, &params).await, conflict());
        fake.set(|v| v.epoch = "epoch-a".into());
        // The conflict released the key.
        assert_eq!(call(&requests, &params).await, accepted());
        // The revision the user saw may be at or below the session's, never above.
        fake.set(|v| v.revision = 41);
        let ahead = Req::new("idem-prompt-000002").params();
        assert_eq!(call(&requests, &ahead).await, invalid());
        fake.set(|v| v.revision = 42);
        assert_eq!(call(&requests, &ahead).await, accepted());
        fake.set(|v| v.revision = 1000);
        assert_eq!(
            call(&requests, &Req::new("idem-prompt-000003").params()).await,
            accepted()
        );
    }

    #[tokio::test]
    async fn a_working_session_or_an_open_question_is_a_conflict_and_a_retry_works_later() {
        let (requests, fake, _) = rig();
        let params = Req::new("idem-prompt-000001").params();
        fake.set(|v| v.working = true);
        assert_eq!(call(&requests, &params).await, conflict());
        fake.set(|v| {
            v.working = false;
            v.question_open = true;
        });
        assert_eq!(call(&requests, &params).await, conflict());
        assert!(fake.sent().is_empty());
        fake.set(|v| v.question_open = false);
        assert_eq!(call(&requests, &params).await, accepted());
        assert_eq!(fake.sent().len(), 1);
    }

    // ---- the write ----

    #[tokio::test]
    async fn a_refused_write_is_a_conflict_that_keeps_no_key() {
        let (requests, fake, _) = rig();
        let params = Req::new("idem-prompt-000001").params();
        fake.send_ok.store(false, Ordering::SeqCst);
        assert_eq!(call(&requests, &params).await, conflict());
        fake.send_ok.store(true, Ordering::SeqCst);
        assert_eq!(call(&requests, &params).await, accepted());
    }

    #[tokio::test]
    async fn a_request_dropped_mid_write_keeps_no_key() {
        let (requests, fake, _) = rig();
        let params = Req::new("idem-prompt-000001").params();
        fake.hang.store(true, Ordering::SeqCst);
        let cut = tokio::time::timeout(Duration::from_millis(50), call(&requests, &params)).await;
        assert!(cut.is_err());
        fake.hang.store(false, Ordering::SeqCst);
        assert_eq!(call(&requests, &params).await, accepted());
    }

    #[tokio::test]
    async fn the_action_id_is_deterministic_safe_and_per_device_session_and_idem() {
        let (requests, fake, _) = rig();
        assert_eq!(
            call(&requests, &Req::new("idem-prompt-000001").params()).await,
            accepted()
        );
        let mut other_session = Req::new("idem-prompt-000001");
        other_session.session_id = "sess-2".into();
        assert_eq!(call(&requests, &other_session.params()).await, accepted());
        assert_eq!(
            call(&requests, &Req::new("idem-prompt-000002").params()).await,
            accepted()
        );
        let ids: Vec<String> = fake.sent().into_iter().map(|s| s.1).collect();
        assert_eq!(ids.len(), 3);
        for id in &ids {
            assert_eq!(id.len(), 32);
            assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
        }
        assert_eq!(
            ids.iter().collect::<std::collections::BTreeSet<_>>().len(),
            3
        );
        // Same inputs, same id, in a fresh table.
        let (again, fake2, _) = rig();
        assert_eq!(
            call(&again, &Req::new("idem-prompt-000001").params()).await,
            accepted()
        );
        assert_eq!(fake2.sent()[0].1, ids[0]);
    }
}
