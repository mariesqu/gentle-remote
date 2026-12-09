//! One invite, one E2EE transcript, and no route from pending pairing into sessions.
use std::{
    cell::Cell,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use gentle_remote_attestation::{
    AuthzError, ChallengeStore, Error, ExpectedApp, SystemClock, Verifier,
};
use gentle_remote_e2ee::{Established, Kind, Opener, Sealer, Transport, host_channel, respond};
use gentle_remote_host_signer::PassphraseSigner;
use gentle_remote_pairing::{
    AdmitError, Clock, ConfirmPrompt, DeviceState, InviteStore, METHOD_HOST_INFO, PendingDevices,
    gate,
};
use gentle_remote_registration::{
    Registrar,
    provisional::{RegistrationCall, RegistrationReply, Reject},
};
use gentle_remote_relay::{
    ControlSession, HostIdentity, InstallError, TokenProvider, control::DataSocket,
};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use crate::{
    pair_commit::Commit,
    pair_resume::{self, Cause, ResumeToken},
    pair_transport::with_live_control,
    pair_wire::{self, MAX_REQUEST, Request},
    relay_devices::Written,
    relay_devices::{self, RelayDevices},
};

pub struct PairSession {
    pending: Arc<Mutex<PendingDevices>>,
    registrar: Registrar,
    head: (u64, [u8; 32]),
    last_rejection: Option<&'static str>,
    attested: Option<([u8; 32], Sealer)>,
    relay_device: Option<String>,
    /// Approval-key fingerprint of the pending registration: the key of its relay-device record.
    fingerprint: Option<String>,
}

impl PairSession {
    /// The pairing's relay device ID, the one the invite was created for. Without it `activate`
    /// installs no resume credential.
    pub fn set_relay_device(&mut self, device: &str) {
        self.relay_device = Some(device.to_owned());
    }

    pub fn new(
        verifier: Arc<Verifier>,
        expected: ExpectedApp,
        counter: u64,
        digest: &[u8; 32],
    ) -> Result<Self, &'static str> {
        let pending = Arc::new(Mutex::new(PendingDevices::new(1)));
        let challenges = ChallengeStore::new(Arc::new(SystemClock), Duration::from_secs(120), 1)
            .map_err(|_| "invalid pairing challenge policy")?;
        let registrar = Registrar::new(verifier, Arc::new(challenges), expected, pending.clone())
            .map_err(|_| "could not start pairing registrar")?;
        Ok(Self {
            pending,
            registrar,
            last_rejection: None,
            attested: None,
            relay_device: None,
            fingerprint: None,
            head: (counter, *digest),
        })
    }

    pub fn failure_reason(&self, fallback: &'static str) -> &'static str {
        self.last_rejection.unwrap_or(fallback)
    }

    /// Return only after both keys are verified. The registration stays pending in `self`.
    pub async fn attest<C: Clock>(
        &mut self,
        data: &mut DataSocket,
        first: Message,
        host: &HostIdentity,
        invites: &mut InviteStore<C>,
    ) -> Result<[u8; 32], &'static str> {
        self.last_rejection = None;
        self.attested = None;
        let channel = host.relay_host_id();
        let transport = Transport::Relay(channel.to_owned());
        let Established {
            ready_json,
            transcript_hash,
            keys,
            ..
        } = respond(host, &first.into_data(), &transport)
            .map_err(|_| "secure pairing handshake rejected")?;
        let (mut seal, mut open) = host_channel(keys);
        data.send(Message::text(ready_json))
            .await
            .map_err(|_| "pairing connection closed")?;
        let invite = recv(data, &mut open).await?;
        let token = std::str::from_utf8(&invite).map_err(|_| "invite invalid")?;
        let grant = invites
            .consume(token, &transport, transcript_hash)
            .map_err(|_| "invite invalid")?;
        self.pending
            .lock()
            .map_err(|_| "pending pairing state unavailable")?
            .admit(grant)
            .map_err(|error| match error {
                AdmitError::Full(_) => "too many pending devices",
                AdmitError::Duplicate => "session already has a pending device",
            })?;
        send(data, &mut seal, json!({"result": {"status": "admitted"}})).await?;

        let mut bound = false;
        loop {
            let bytes = recv(data, &mut open)
                .await
                .map_err(|cause| self.failure_reason(cause))?;
            let request: Request = serde_json::from_slice(&bytes)
                .map_err(|_| self.failure_reason("invalid pairing request"))?;
            let mut done = false;
            let result = if gate(DeviceState::Pending, &request.method).is_err() {
                None
            } else if request.method == METHOD_HOST_INFO {
                Some(json!({
                    "versions": ["pairing-provisional-1"],
                    "features": gentle_remote_registration::capabilities(),
                    "head": {"counter": self.head.0, "digest": hex::encode(self.head.1)},
                }))
            } else {
                match pair_wire::call(request.params) {
                    Some(call)
                        if bound
                            == matches!(
                                call,
                                RegistrationCall::Challenge | RegistrationCall::Register { .. }
                            ) =>
                    {
                        self.registrar
                            .handle_detailed(&transcript_hash, channel, call)
                            .await
                            .inspect_err(|reject| {
                                self.last_rejection = Some(rejection_category(reject));
                            })
                            .ok()
                            .map(|reply| {
                                bound |= reply == RegistrationReply::ConnectionBound;
                                if let RegistrationReply::Pending { fingerprint } = &reply {
                                    self.fingerprint =
                                        Some(relay_devices::sidecar_key(fingerprint));
                                    done = true;
                                }
                                pair_wire::reply(reply)
                            })
                    }
                    _ => None,
                }
            };
            let reply = match result {
                Some(result) => json!({"result": result}),
                None => json!({"error": "unauthorized"}),
            };
            send(data, &mut seal, reply)
                .await
                .map_err(|cause| self.failure_reason(cause))?;
            if done {
                self.last_rejection = None;
                self.attested = Some((transcript_hash, seal));
                return Ok(transcript_hash);
            }
        }
    }

    /// Activate only the attested transcript, and only after both local prompts and
    /// the install rendezvous. `past_commit_point` tells the CLI not to abandon the outcome.
    /// After the commit it records the phone's relay device beside the registry, installs a
    /// relay resume credential for it (`set_relay_device`) and seals the token into the
    /// activation reply. The registry is already committed, so a failed install is not rolled
    /// back: the activation is sent without a token and the fourth result is the static cause.
    /// The install adds at most `RESUME_INSTALL_TIMEOUT` after the commit; the phone keeps
    /// waiting for the reply for up to five minutes from `pending`, so the reply is not at risk.
    pub async fn activate<P: TokenProvider>(
        &mut self,
        control: &mut ControlSession<P>,
        data: &mut DataSocket,
        registry: PathBuf,
        signer: PassphraseSigner,
        mut prompt: impl ConfirmPrompt + Send + 'static,
        past_commit_point: &Cell<bool>,
    ) -> Result<(u64, String, bool, Result<bool, &'static str>), &'static str> {
        let (hash, mut seal) = self.attested.take().ok_or("no attested pairing")?;
        let sidecar = RelayDevices::new(relay_devices::beside(&registry));
        let pending = self.pending.clone();
        let head = self.head;
        let (at_boundary, boundary) = oneshot::channel();
        let (permit, permitted) = oneshot::channel();
        let (finish, mut finished) = oneshot::channel();
        std::thread::spawn(move || {
            let mut store = Commit::new(registry, signer, head, move || {
                at_boundary.send(()).is_ok() && permitted.blocking_recv().is_ok()
            });
            let result = pending
                .lock()
                .map_err(|_| "pending pairing state unavailable")
                .and_then(|mut pending| {
                    pending
                        .confirm(&hash, &mut prompt, &mut store, &|_| !finish.is_closed())
                        .map_err(|error| match error {
                            gentle_remote_pairing::ActivationError::Declined => {
                                "confirmation declined"
                            }
                            gentle_remote_pairing::ActivationError::PromptFailed => {
                                "confirmation prompt failed"
                            }
                            _ => "pairing activation refused",
                        })
                });
            let _ = finish.send(
                store
                    .outcome
                    .unwrap_or_else(|| result.and(Err("pairing activation refused"))),
            );
        });
        let early = with_live_control(control, async {
            tokio::select! {
                biased;
                error = watch_peer(data) => Err(error),
                result = &mut finished => Ok(Some(result.map_err(|_| "pairing worker stopped")?)),
                ready = boundary => {
                    if ready.is_err() {
                        return Ok(Some((&mut finished).await.map_err(|_| "pairing worker stopped")?));
                    }
                    past_commit_point.set(true);
                    permit.send(()).map_err(|_| "pairing worker stopped")?;
                    Ok(None)
                }
            }
        }).await?;
        let (counter, digest) = match early {
            Some(result) => result?,
            None => finished.await.map_err(
                |_| "registry outcome unknown; check the registry before re-running pair",
            )??,
        };
        let record = self.relay_device.take().zip(self.fingerprint.take());
        let record = record.map(|(device, fingerprint)| (sidecar, fingerprint, device));
        // The commit is durable regardless of whether the phone receives this reply.
        let (replied, reconnect) = finish_activation(
            control,
            record,
            data,
            &mut seal,
            (counter, &digest),
            RESUME_INSTALL_TIMEOUT + Duration::from_secs(1),
        )
        .await;
        Ok((counter, digest, replied, reconnect.map_err(Cause::text)))
    }
}

/// What `finish_activation` needs from the relay control session.
pub(crate) trait CredentialInstaller {
    fn install(
        &mut self,
        device: &str,
        hash: &str,
    ) -> impl Future<Output = Result<(), InstallError>>;
}

impl<P: TokenProvider> CredentialInstaller for ControlSession<P> {
    async fn install(&mut self, device: &str, hash: &str) -> Result<(), InstallError> {
        self.install_resume_credential(device, hash, RESUME_INSTALL_TIMEOUT)
            .await
    }
}

/// After the registry commit: record the relay device, install the credential, and send the
/// activation reply (with the token only if the relay accepted its hash). Returns whether the
/// reply was written and why no credential exists (`Ok` says whether the device record is also
/// durable). Only an explicit refusal removes the record again: after a timeout or a lost
/// control connection the relay may still hold the credential, so the record stays and `serve`
/// can revoke it if the phone is removed. The record's file I/O (it can wait for the lock)
/// runs on the blocking pool, off the async thread that drives the relay control session.
async fn finish_activation(
    installer: &mut impl CredentialInstaller,
    record: Option<(RelayDevices, String, String)>,
    data: &mut (impl Sink<Message> + Unpin),
    seal: &mut Sealer,
    (counter, digest): (u64, &str),
    wait: Duration,
) -> (bool, Result<bool, Cause>) {
    let durable = std::cell::Cell::new(true);
    let installed = pair_resume::provision(|hash| {
        let durable = &durable;
        async move {
            let (list, fingerprint, device) = record.ok_or(Cause::NoDevice)?;
            let write = {
                let (list, fingerprint, device) =
                    (list.clone(), fingerprint.clone(), device.clone());
                tokio::task::spawn_blocking(move || list.insert(&fingerprint, &device))
            };
            let written = write.await.ok().and_then(Result::ok);
            durable.set(written.ok_or(Cause::NotRecorded)? == Written::Durable);
            let result = match tokio::time::timeout(wait, installer.install(&device, &hash)).await {
                Ok(result) => result.map_err(Cause::Install),
                Err(_) => Err(Cause::Install(InstallError::Timeout)),
            };
            if matches!(result, Err(Cause::Install(InstallError::Refused(_)))) {
                let _ = tokio::task::spawn_blocking(move || list.remove(&fingerprint)).await;
            }
            result
        }
    })
    .await;
    let replied = deliver_activation(data, seal, counter, digest, installed.as_ref().ok()).await;
    (replied, installed.map(|_| durable.get()))
}

async fn watch_peer(data: &mut DataSocket) -> &'static str {
    loop {
        match data.next().await {
            Some(Ok(Message::Ping(_) | Message::Pong(_))) if data.flush().await.is_ok() => (),
            Some(Ok(Message::Text(_) | Message::Binary(_))) => {
                return "unexpected frame during local confirmation";
            }
            _ => return "phone disconnected before registry commit",
        }
    }
}

// Do not format registrar errors or their source detail; emit only these static categories.
fn rejection_category(reject: &Reject) -> &'static str {
    match reject {
        Reject::Attestation(Error::Challenge(_)) => "attestation challenge rejected",
        Reject::Challenge(_) => "could not issue attestation challenge",
        Reject::Attestation(_) => "attestation certificate verification failed",
        Reject::Authz(rule) => authz_category(rule),
        Reject::Activation(_) => "registration key binding rejected",
        _ => "registration rejected",
    }
}

// Name the policy rule that failed. Each text is static and carries no attested or peer data.
fn authz_category(rule: &AuthzError) -> &'static str {
    match rule {
        AuthzError::Malformed => "attestation key policy rejected: malformed key description",
        AuthzError::UnsupportedVersion => {
            "attestation key policy rejected: attestation version below 3"
        }
        AuthzError::AttestationSecurityLevel | AuthzError::KeymasterSecurityLevel => {
            "attestation key policy rejected: key is not in a TEE or StrongBox"
        }
        AuthzError::Purpose => "attestation key policy rejected: purpose is not sign-only",
        AuthzError::Algorithm | AuthzError::Curve => {
            "attestation key policy rejected: key is not EC P-256"
        }
        AuthzError::NoAuthRequired | AuthzError::UserAuthType | AuthzError::AuthTimeout => {
            "attestation key policy rejected: approval key is not bound to per-use authentication"
        }
        AuthzError::PackageName => "attestation key policy rejected: app package does not match",
        AuthzError::NotGenerated => {
            "attestation key policy rejected: key was not generated in hardware"
        }
        AuthzError::UnverifiedBoot => {
            "attestation key policy rejected: device boot is not verified and locked"
        }
        AuthzError::CertDigest => {
            "attestation key policy rejected: app signing certificate does not match"
        }
        AuthzError::KeyMismatch => {
            "attestation key policy rejected: attested key is not the registration key"
        }
        AuthzError::ConnectionAuthentication => {
            "attestation key policy rejected: connection key requires authentication or unlock"
        }
    }
}

pub(crate) async fn recv(
    data: &mut (impl Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin),
    open: &mut Opener,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    loop {
        match data.next().await {
            Some(Ok(Message::Binary(frame))) if frame.len() <= MAX_REQUEST => {
                return open
                    .open(Kind::Binary, &frame)
                    .map(Zeroizing::new)
                    .map_err(|_| "encrypted pairing frame rejected");
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(Message::Text(_) | Message::Binary(_))) => {
                return Err("invalid encrypted pairing frame");
            }
            _ => return Err("pairing connection closed"),
        }
    }
}

const RESUME_INSTALL_TIMEOUT: Duration = Duration::from_secs(10);

async fn deliver_activation(
    data: &mut (impl Sink<Message> + Unpin),
    seal: &mut Sealer,
    counter: u64,
    digest: &str,
    token: Option<&ResumeToken>,
) -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        send_bytes(
            data,
            seal,
            &pair_resume::activation_bytes(counter, digest, token),
        )
        .await?;
        data.send(Message::Close(None))
            .await
            .map_err(|_| "pairing connection closed")
    })
    .await
    .is_ok_and(|result| result.is_ok())
}

pub(crate) async fn send(
    data: &mut (impl Sink<Message> + Unpin),
    seal: &mut Sealer,
    reply: Value,
) -> Result<(), &'static str> {
    send_bytes(data, seal, Zeroizing::new(reply.to_string()).as_bytes()).await
}

/// Seal and send one reply. The sealing API takes a plain slice and returns a plain `Vec`: the
/// plaintext copy it makes is inside the e2ee crate and out of reach from here.
async fn send_bytes(
    data: &mut (impl Sink<Message> + Unpin),
    seal: &mut Sealer,
    bytes: &[u8],
) -> Result<(), &'static str> {
    let frame = seal
        .seal(Kind::Binary, bytes)
        .map_err(|_| "could not seal pairing reply")?;
    data.send(Message::binary(frame))
        .await
        .map_err(|_| "pairing connection closed")
}

#[tokio::test]
async fn failed_close_makes_activation_delivery_uncertain() {
    use gentle_remote_e2ee::Direction;
    let mut frames = Vec::new();
    let mut data = Box::pin(futures_util::sink::unfold((), |(), frame: Message| {
        let result = if frame.is_close() { Err(()) } else { Ok(()) };
        frames.push(frame);
        std::future::ready(result)
    }));
    let mut seal = Sealer::new(&[1; 32], &[2; 32], Direction::DesktopToMobile);
    let replied = deliver_activation(&mut data, &mut seal, 1, &"ab".repeat(32), None).await;
    drop(data);
    assert!(frames[0].is_binary() && frames[1].is_close());
    assert!(!replied);
}

#[cfg(test)]
mod activation_tests {
    use super::*;
    use gentle_remote_e2ee::Direction;

    /// A control session stand-in: answers an install as told and notes the hash it was given.
    struct Fake {
        answer: Option<Result<(), InstallError>>,
        hash: Option<String>,
    }

    impl CredentialInstaller for Fake {
        async fn install(&mut self, device: &str, hash: &str) -> Result<(), InstallError> {
            assert_eq!(device, "dev-1");
            self.hash = Some(hash.to_owned());
            match self.answer {
                Some(result) => result,
                None => std::future::pending().await,
            }
        }
    }

    struct Outcome {
        replied: bool,
        reconnect: Result<bool, Cause>,
        reply: Value,
        hash: Option<String>,
        list: Result<std::collections::BTreeMap<String, String>, &'static str>,
    }

    async fn run(
        answer: Option<Result<(), InstallError>>,
        record: bool,
        bad_list: bool,
    ) -> Outcome {
        let dir = tempfile::tempdir().unwrap();
        let path = if bad_list {
            dir.path().join("missing-dir/list")
        } else {
            dir.path().join("list")
        };
        let list = RelayDevices::new(path);
        let mut fake = Fake { answer, hash: None };
        let mut frames = Vec::new();
        let mut data = Box::pin(futures_util::sink::unfold((), |(), frame: Message| {
            frames.push(frame);
            std::future::ready(Ok::<(), ()>(()))
        }));
        let mut seal = Sealer::new(&[1; 32], &[2; 32], Direction::DesktopToMobile);
        let (replied, reconnect) = finish_activation(
            &mut fake,
            record.then(|| (list.clone(), "fp-1".to_owned(), "dev-1".to_owned())),
            &mut data,
            &mut seal,
            (7, &"ab".repeat(32)),
            Duration::from_millis(100),
        )
        .await;
        drop(data);
        let mut open = Opener::new(&[1; 32], &[2; 32], Direction::DesktopToMobile);
        let bytes = open
            .open(Kind::Binary, &frames[0].clone().into_data())
            .unwrap();
        Outcome {
            replied,
            reconnect,
            reply: serde_json::from_slice(&bytes).unwrap(),
            hash: fake.hash,
            list: list.load(),
        }
    }

    /// The activation went out without a token. `kept`: the device record is still there.
    fn without_token(o: &Outcome, kept: bool) {
        assert!(o.replied);
        assert_eq!(
            o.reply,
            json!({"result":{"status":"activated","head":{"counter":7,"digest":"ab".repeat(32)}}})
        );
        let records = o.list.as_ref().map_or(0, |l| l.len());
        assert_eq!(records, usize::from(kept), "device record kept: {kept}");
    }

    #[tokio::test]
    async fn an_accepted_install_seals_the_token_whose_hash_it_installed_and_keeps_the_record() {
        let o = run(Some(Ok(())), true, false).await;
        assert!(o.replied && o.reconnect == Ok(true));
        let token = o.reply["result"]["resume_token"].as_str().unwrap();
        use base64::Engine as _;
        let hash = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(<sha2::Sha256 as sha2::Digest>::digest(token.as_bytes()));
        assert_eq!(o.hash.unwrap(), hash);
        assert_eq!(
            o.list.unwrap(),
            [("fp-1".to_owned(), "dev-1".to_owned())].into()
        );
    }

    #[tokio::test]
    async fn a_refused_install_still_activates_without_a_token_and_names_why() {
        let refused = InstallError::Refused(Some("invalid_direct_authorization"));
        let o = run(Some(Err(refused)), true, false).await;
        // An explicit refusal proves the relay holds nothing, so the record is removed again.
        without_token(&o, false);
        assert_eq!(o.reconnect, Err(Cause::Install(refused)));
        assert_eq!(
            o.reconnect.unwrap_err().text(),
            "relay refused: invalid_direct_authorization"
        );
    }

    #[tokio::test]
    async fn a_silent_or_dropped_relay_keeps_the_record_because_it_may_hold_the_credential() {
        let o = run(None, true, false).await;
        without_token(&o, true);
        assert_eq!(o.reconnect, Err(Cause::Install(InstallError::Timeout)));
        let o = run(Some(Err(InstallError::Closed)), true, false).await;
        without_token(&o, true);
        assert_eq!(o.reconnect, Err(Cause::Install(InstallError::Closed)));
    }

    #[tokio::test]
    async fn no_relay_device_or_an_unwritable_record_means_no_install_is_attempted() {
        let o = run(Some(Ok(())), false, false).await;
        without_token(&o, false);
        assert_eq!((o.reconnect, o.hash), (Err(Cause::NoDevice), None));
        let o = run(Some(Ok(())), true, true).await;
        assert!(o.replied && o.reply["result"].get("resume_token").is_none());
        assert_eq!((o.reconnect, o.hash), (Err(Cause::NotRecorded), None));
    }
}

#[cfg(test)]
mod authz_text_tests {
    use super::*;

    const PREFIX: &str = "attestation key policy rejected: ";

    // Each inner slice is one intentionally grouped text; groups must differ from each other.
    fn groups() -> Vec<Vec<AuthzError>> {
        use AuthzError::*;
        vec![
            vec![Malformed],
            vec![UnsupportedVersion],
            vec![AttestationSecurityLevel, KeymasterSecurityLevel],
            vec![Purpose],
            vec![Algorithm, Curve],
            vec![NoAuthRequired, UserAuthType, AuthTimeout],
            vec![PackageName],
            vec![NotGenerated],
            vec![UnverifiedBoot],
            vec![CertDigest],
            vec![KeyMismatch],
            vec![ConnectionAuthentication],
        ]
    }

    #[test]
    fn every_rule_has_a_prefixed_text_distinct_across_groups() {
        let mut seen = std::collections::HashSet::new();
        for group in groups() {
            let first = authz_category(&group[0]);
            for rule in &group {
                let text = authz_category(rule);
                assert!(text.starts_with(PREFIX), "{rule:?}: {text}");
                assert!(text.len() > PREFIX.len(), "{rule:?}");
                assert_eq!(text, first, "{rule:?} must share its group's text");
            }
            assert!(seen.insert(first), "duplicate text across groups: {first}");
        }
    }

    #[test]
    fn unverified_boot_names_the_boot_rule() {
        let expected = "attestation key policy rejected: device boot is not verified and locked";
        assert_eq!(authz_category(&AuthzError::UnverifiedBoot), expected);
        assert_eq!(
            rejection_category(&Reject::Authz(AuthzError::UnverifiedBoot)),
            expected
        );
    }
}
