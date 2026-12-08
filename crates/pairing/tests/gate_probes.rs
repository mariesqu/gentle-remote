//! Regression tests adapted from the independent verifier's probe: untrusted pairing input
//! never panics, junk never spends a live invite, and the pre-activation gate is exact.
//! Deterministic seed, bounded iterations.
use gentle_remote_e2ee::Transport;
use gentle_remote_pairing::{
    ApprovalKey, Clock, DeviceState, InviteError, InviteStore, Unauthorized, gate,
    parse_pairing_code,
};

const ITERATIONS: usize = 2_000;

/// xorshift64: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

struct FixedClock;

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        1000
    }
}

#[test]
fn untrusted_inputs_never_panic_and_junk_never_spends_a_live_invite() {
    for s in [
        "orca://",
        "gentle-remote://",
        "gentle-remote://pαir?code=x",
        "GENTLE-REMOTE://PAIR#",
        "gentle-remote://pair?code=a&code=b#c",
        "gentle-remote://pair\u{1F600}?code=x",
        " \u{2028}gentle-remote://pair?code=e30 ",
        "orca://pαir?code=x",
        "orcä://pair",
        "ORCA://PAIR#",
        "orca://pair/?code=",
        "orca://pair?code=a&code=b#c",
        "é",
        "orca://pair?code=ééé",
        "===",
        "a",
        "orca://pair\u{1F600}?code=x",
        " \u{2028}orca://pair?code=e30 ",
    ] {
        let _ = parse_pairing_code(s, 0);
    }
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let alphabet: Vec<char> = "orca:/pai?=#&cdeAZ09+-_.é\u{1F600} {}\"".chars().collect();
    let mut store = InviteStore::new(FixedClock, 4);
    let issued = store.issue(Transport::Direct, 1000).unwrap();
    for _ in 0..ITERATIONS {
        let len = (rng.next() % 80) as usize;
        let s: String = (0..len)
            .map(|_| alphabet[(rng.next() as usize) % alphabet.len()])
            .collect();
        let _ = parse_pairing_code(&s, rng.next());
        let _ = store.consume(&s, &Transport::Relay(s.clone()), [0; 32]);
        let bytes: Vec<u8> = (0..(rng.next() % 70) as usize)
            .map(|_| rng.next() as u8)
            .collect();
        let _ = ApprovalKey::from_sec1(&bytes);
    }
    // The live invite survived all the junk, then is single use.
    assert!(
        store
            .consume(&issued.token, &Transport::Direct, [1; 32])
            .is_ok()
    );
    assert_eq!(
        store
            .consume(&issued.token, &Transport::Direct, [1; 32])
            .unwrap_err(),
        InviteError::Invalid
    );
}

#[test]
fn near_miss_method_names_are_unauthorized_while_pending() {
    for m in [
        "device.registerApprovalKey\0",
        "host.info\n",
        "Host.info",
        "session.list",
        "device.registerapprovalkey",
        "host.info\u{200b}",
    ] {
        assert_eq!(gate(DeviceState::Pending, m), Err(Unauthorized), "{m:?}");
    }
}
