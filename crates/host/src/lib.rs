pub mod pair_transport;

use base64::{Engine, engine::general_purpose::STANDARD};
use gentle_remote_e2ee::Transport;
use gentle_remote_pairing::{Clock, InviteStore, PairingOffer, RelayOffer, Scope};
use qrcode::{QrCode, render::unicode};

pub const INVITE_MS: u64 = 300_000;

pub fn issue_offer<C: Clock>(
    clock: C,
    mut relay: RelayOffer,
    public: &[u8; 32],
) -> Result<(String, InviteStore<C>), &'static str> {
    let deadline = relay.invite_expires_at;
    let ttl = deadline.saturating_sub(clock.now_ms()).min(INVITE_MS);
    let mut invites = InviteStore::new(clock, 1);
    let invite = invites
        .issue(Transport::Relay(relay.relay_host_id.clone()), ttl)
        .map_err(|_| "pairing invite expired")?;
    // The store samples its own clock; never publish an invite that outlives the relay.
    if invite.expires_at_ms > deadline {
        return Err("pairing invite expired while preparing offer");
    }
    relay.invite_expires_at = invite.expires_at_ms;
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
    Ok((format!("{qr}\n{code}\n"), invites))
}
