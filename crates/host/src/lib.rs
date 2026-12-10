pub mod approvals;
pub mod init;
pub mod mint_client;
pub mod mint_key;
mod pair_commit;
mod pair_resume;
pub mod pair_session;
pub mod pair_transport;
mod pair_wire;
pub mod relay_devices;
pub mod requests;
pub mod revoke;
pub mod serve;
pub mod serve_run;
pub mod sessions;
pub mod subscribe;

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::time::Instant;

use base64::{Engine, engine::general_purpose::STANDARD};
use gentle_remote_e2ee::Transport;
use gentle_remote_pairing::{Clock, InviteStore, PairingOffer, RelayOffer, Scope};
use qrcode::{QrCode, render::unicode};

const INVITE_MS: u64 = 300_000;

pub struct OfferClock<C>(C, Arc<OnceLock<()>>, u64);

impl<C: Clock> Clock for OfferClock<C> {
    fn now_ms(&self) -> u64 {
        self.1.get().map_or(self.2, |_| self.0.now_ms())
    }
}

type PreparedOffer<C> = (String, InviteStore<OfferClock<C>>, Instant);

pub fn issue_offer<C: Clock>(
    clock: C,
    mut relay: RelayOffer,
    public: &[u8; 32],
) -> Result<PreparedOffer<C>, &'static str> {
    let issued = Instant::now();
    let now = clock.now_ms();
    let deadline = now.saturating_add(INVITE_MS).min(relay.invite_expires_at);
    // Freeze the store's issuance reads at the same instant; consumption uses the live clock.
    let frozen = Arc::new(OnceLock::new());
    let ttl = deadline.saturating_sub(now);
    let mut invites = InviteStore::new(OfferClock(clock, frozen.clone(), now), 1);
    let invite = invites
        .issue(Transport::Relay(relay.relay_host_id.clone()), ttl)
        .map_err(|_| "pairing invite expired")?;
    let _ = frozen.set(());
    relay.invite_expires_at = deadline;
    let mut offer = PairingOffer::new(
        relay.cell_url.clone(),
        invite.token.to_string(),
        STANDARD.encode(public),
        Some(relay),
    );
    offer.scope = Some(Scope::Mobile);
    let code = offer.encode().map_err(|_| "invalid pairing offer")?;
    let qr = QrCode::new(code.as_bytes())
        .map_err(|_| "pairing offer does not fit a QR")?
        .render::<unicode::Dense1x2>()
        .build();
    Ok((
        format!("{qr}\n{code}\n"),
        invites,
        issued + Duration::from_millis(ttl),
    ))
}
