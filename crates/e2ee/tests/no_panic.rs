//! Regression test adapted from the independent verifier's probe: untrusted wire input never
//! panics. Deterministic seed, bounded iterations.
use gentle_remote_e2ee::{
    Clock, Direction, Hello, Kind, Opener, Purpose, Ready, RelayChallenge, RelayHostContext,
    StaticHostKey, Transport, Zeroizing, answer_relay_host_challenge, authenticate_device, respond,
    verify_device_proof,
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

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = (self.next() as usize) % (max + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }
}

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

#[test]
fn untrusted_inputs_never_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let host = StaticHostKey::from_secret(Zeroizing::new([7; 32]));
    let seeds: [&[u8]; 6] = [
        br#"{"type":"e2ee_hello","v":2}"#,
        br#"{"type":"e2ee_hello","v":2,"clientPublicKeyB64":"x","clientNonceB64":"y","capabilities":{"framing":7,"payloadKinds":1},"context":5}"#,
        br#"{"type":"e2ee_ready","v":2,"desktopPublicKeyB64":1,"clientNonceB64":1,"desktopNonceB64":1,"selection":[],"context":{}}"#,
        br#"{"type":"e2ee_hello","v":2.0}"#,
        b"\xff\xfe",
        br#"{"type":"e2ee_hello","v":18446744073709551616}"#,
    ];
    for s in seeds {
        let _ = Hello::parse(s);
        let _ = Ready::parse(s);
        let _ = respond(&host, s, [0; 32], &Transport::Direct);
    }
    let ctx = RelayHostContext {
        relay_origin: "",
        user_id: "",
        profile_id: "",
        organization_id: "",
        relay_host_id: "",
        assignment_epoch: 0,
        previous_generation: None,
        resume_requested: false,
    };
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../../docs/vectors/device-proof-p256.json")).unwrap();
    let spki = hex::decode(vector["spki"].as_str().unwrap()).unwrap();
    for _ in 0..ITERATIONS {
        let b = rng.bytes(300);
        let _ = Hello::parse(&b);
        let _ = Ready::parse(&b);
        let _ = authenticate_device(&[0; 32], &b, &b);
        let _ = authenticate_device(&[0; 32], &spki, &b);
        let mut opener = Opener::new(&[1; 32], &[2; 32], Direction::MobileToDesktop);
        let _ = opener.open(Kind::Binary, &b);
        // A relay ephemeral key with a random low-order-ish prefix and a random ciphertext.
        let mut key = [0u8; 32];
        key[0] = rng.next() as u8;
        key[5] = rng.next() as u8;
        let challenge = RelayChallenge {
            challenge_id: String::new(),
            relay_ephemeral_public_key: key,
            nonce: [3; 24],
            ciphertext: rng.bytes(64),
            expires_at: rng.next(),
        };
        let _ = answer_relay_host_challenge(&host, &challenge, &ctx, &FixedClock(rng.next()));
        let _ = verify_device_proof(
            &[rng.next() as u8; 32],
            Purpose::Auth,
            &[0; 32],
            &[rng.next() as u8; 64],
        );
    }
}
