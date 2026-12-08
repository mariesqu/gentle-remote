//! One invite, one E2EE transcript, and no route from pending pairing into sessions.
use std::{
    cell::Cell,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{Sink, SinkExt, StreamExt};
use gentle_remote_attestation::{ChallengeStore, Error, ExpectedApp, SystemClock, Verifier};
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
use gentle_remote_relay::{ControlSession, HostIdentity, TokenProvider, control::DataSocket};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use crate::{
    pair_commit::Commit,
    pair_transport::with_live_control,
    pair_wire::{self, MAX_REQUEST, Request},
};

pub struct PairSession {
    pending: Arc<Mutex<PendingDevices>>,
    registrar: Registrar,
    head: (u64, [u8; 32]),
    last_rejection: Option<&'static str>,
    attested: Option<([u8; 32], Sealer)>,
}

impl PairSession {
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
                                done = matches!(reply, RegistrationReply::Pending { .. });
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
    /// the install rendezvous. `installing` tells the CLI not to abandon the outcome.
    pub async fn activate<P: TokenProvider>(
        &mut self,
        control: &mut ControlSession<P>,
        data: &mut DataSocket,
        registry: PathBuf,
        signer: PassphraseSigner,
        mut prompt: impl ConfirmPrompt + Send + 'static,
        installing: &Cell<bool>,
    ) -> Result<(u64, String, bool), &'static str> {
        let (hash, mut seal) = self.attested.take().ok_or("no attested pairing")?;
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
                    installing.set(true);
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
        // The commit is durable regardless of whether the phone receives this reply.
        let replied = deliver_activation(data, &mut seal, counter, &digest).await;
        Ok((counter, digest, replied))
    }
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
        Reject::Authz(_) => "attestation key policy rejected",
        Reject::Activation(_) => "registration key binding rejected",
        _ => "registration rejected",
    }
}

async fn recv(
    data: &mut DataSocket,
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

async fn deliver_activation(
    data: &mut (impl Sink<Message> + Unpin),
    seal: &mut Sealer,
    counter: u64,
    digest: &str,
) -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        send(
            data,
            seal,
            json!({"result":{"status":"activated","head":{"counter":counter,"digest":digest}}}),
        )
        .await?;
        data.send(Message::Close(None))
            .await
            .map_err(|_| "pairing connection closed")
    })
    .await
    .is_ok_and(|result| result.is_ok())
}

async fn send(
    data: &mut (impl Sink<Message> + Unpin),
    seal: &mut Sealer,
    reply: Value,
) -> Result<(), &'static str> {
    let bytes = Zeroizing::new(reply.to_string());
    let frame = seal
        .seal(Kind::Binary, bytes.as_bytes())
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
    let replied = deliver_activation(&mut data, &mut seal, 1, &"ab".repeat(32)).await;
    drop(data);
    assert!(frames[0].is_binary() && frames[1].is_close());
    assert!(!replied);
}
