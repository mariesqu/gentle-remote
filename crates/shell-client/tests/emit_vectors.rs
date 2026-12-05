//! Regenerates the shared fixture values of `docs/vectors/local-channel-handshake.json`
//! with the crate's own `compute_mac`. Ignored by the suite (the values are pinned by
//! `tests/vectors.rs`); run on demand with:
//! `cargo test -p gentle-remote-shell-client --test emit_vectors -- --ignored --nocapture`
//! and transcribe the output into the fixture, then update both suites' expectations.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gentle_remote_shell_client::{DOMAIN, MAC_BYTES, compute_mac};
use sha2::{Digest, Sha256};

fn mac(secret: &[u8], role: &[u8], h: &[u8], b: &[u8], channel: &str) -> String {
    URL_SAFE_NO_PAD.encode(compute_mac(secret, role, h, b, channel))
}

#[test]
#[ignore]
fn emit() {
    let secret: Vec<u8> = (1..=32u8).collect();
    let host_nonce: Vec<u8> = (33..=64u8).collect();
    let bridge_nonce: Vec<u8> = (65..=96u8).collect();
    let wrong_secret: Vec<u8> = [0xa5u8; 32].to_vec();
    let unix = "s-0123456789ab.sock";
    let profile = "C:\\Users\\alicia";
    let u = hex(Sha256::digest(profile.as_bytes()));
    let pipe = format!("\\\\.\\pipe\\gentle-remote-{}-s-0123456789ab", &u[..12]);
    println!("secret          = {}", URL_SAFE_NO_PAD.encode(&secret));
    println!("hostNonce       = {}", URL_SAFE_NO_PAD.encode(&host_nonce));
    println!(
        "bridgeNonce     = {}",
        URL_SAFE_NO_PAD.encode(&bridge_nonce)
    );
    println!(
        "presentedSecret = {}",
        URL_SAFE_NO_PAD.encode(&wrong_secret)
    );
    println!("unix channel    = {unix}");
    println!("windows channel = {pipe}");
    println!(
        "unix    hostMac   = {}",
        mac(&secret, b"host", &host_nonce, &bridge_nonce, unix)
    );
    println!(
        "unix    bridgeMac = {}",
        mac(&secret, b"bridge", &host_nonce, &bridge_nonce, unix)
    );
    println!(
        "win     hostMac   = {}",
        mac(&secret, b"host", &host_nonce, &bridge_nonce, &pipe)
    );
    println!(
        "win     bridgeMac = {}",
        mac(&secret, b"bridge", &host_nonce, &bridge_nonce, &pipe)
    );
    println!(
        "wrongSecret mac  = {}",
        mac(&wrong_secret, b"bridge", &host_nonce, &bridge_nonce, unix)
    );
    println!(
        "swappedNonces   = {}",
        mac(&secret, b"bridge", &bridge_nonce, &host_nonce, unix)
    );
    println!(
        "wrongChannel    = {}",
        mac(
            &secret,
            b"bridge",
            &host_nonce,
            &bridge_nonce,
            "s-ffffffffffff.sock"
        )
    );
    println!(
        "wrongRole       = {}",
        mac(&secret, b"host", &host_nonce, &bridge_nonce, unix)
    );
    let honest = mac(&secret, b"bridge", &host_nonce, &bridge_nonce, unix);
    println!("truncatedMac    = {}", &honest[..honest.len() - 1]);
    println!("invalidMac      = {}+{}", "A".repeat(21), "A".repeat(21));
    println!("domain len      = {}", DOMAIN.len());
    println!("mac len         = {MAC_BYTES}");
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
