use std::cell::Cell;

use gentle_remote_e2ee::Transport;
use gentle_remote_host::issue_offer;
use gentle_remote_pairing::{Clock, InviteError, RelayOffer, parse_pairing_code};

struct TestClock<'a>(&'a Cell<u64>);

impl Clock for TestClock<'_> {
    fn now_ms(&self) -> u64 {
        let now = self.0.get();
        self.0.set(now + 1);
        now
    }
}

fn relay(expires: u64) -> RelayOffer {
    RelayOffer::new(
        "https://relay.example.test".into(),
        "https://relay.example.test".into(),
        1,
        "abcdefghijklmnop".into(),
        "A".repeat(43),
        expires,
    )
}

#[test]
fn qr_text_round_trips_and_invite_cannot_be_replayed() {
    let now = Cell::new(1000);
    let (terminal, mut store, _) = issue_offer(TestClock(&now), relay(600_000), &[1; 32]).unwrap();
    let (qr, text) = terminal.trim_end().rsplit_once('\n').unwrap();
    assert!(qr.contains('█'));
    let offer = parse_pairing_code(text, now.get()).unwrap();
    let relay = offer.relay.unwrap();
    assert_eq!(relay.invite_expires_at, 301_000);
    assert_ne!(relay.invite_token, offer.device_token);
    let transport = Transport::Relay(relay.relay_host_id);
    assert!(
        store
            .consume(&offer.device_token, &transport, [1; 32])
            .is_ok()
    );
    assert_eq!(
        store.consume(&offer.device_token, &transport, [2; 32]),
        Err(InviteError::Invalid)
    );
}

#[tokio::test(start_paused = true)]
async fn wall_clock_step_cannot_extend_the_offer_wait() {
    use std::{future::pending, time::Duration};
    use tokio::time::{Instant, timeout_at};

    let start = Instant::now();
    let wall = Cell::new(120_000);
    let (_, _, deadline) = issue_offer(TestClock(&wall), relay(600_000), &[1; 32]).unwrap();
    wall.set(60_000);
    assert!(timeout_at(deadline, pending::<()>()).await.is_err());
    assert_eq!(start.elapsed(), Duration::from_secs(300));
}

#[test]
fn relay_expiry_caps_offer_and_store() {
    let now = Cell::new(1000);
    assert!(issue_offer(TestClock(&now), relay(1000), &[1; 32]).is_err());
    let (terminal, mut store, _) = issue_offer(TestClock(&now), relay(2000), &[1; 32]).unwrap();
    let text = terminal.lines().last().unwrap();
    let offer = parse_pairing_code(text, 1999).unwrap();
    let relay = offer.relay.unwrap();
    assert_eq!(relay.invite_expires_at, 2000);
    now.set(2000);
    assert!(parse_pairing_code(text, 2000).is_err());
    assert_eq!(
        store.consume(
            &offer.device_token,
            &Transport::Relay(relay.relay_host_id),
            [1; 32]
        ),
        Err(InviteError::Invalid)
    );
}
