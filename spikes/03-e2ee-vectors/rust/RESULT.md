# Spike 3 (Rust half, T5) — Rust reproduces the E2EE v2 vectors

## Question
- S3: "3. **E2EE v2 vectors.** Golden vectors for handshake, key schedule, counters and framing generated from the pinned TypeScript; a Rust prototype reproduces them byte for byte. Confirms v2-only is viable with the current mobile transport."
- S8(a) (spike 3): "does Rust `crypto_box` reproduce the host challenge and the v2 transcript byte for byte"

## Commands
```
cd spikes/03-e2ee-vectors/rust
. "$HOME/.cargo/env"      # rustc 1.100.1
cargo test
```
Crates (all RustCrypto/dalek, no custom crypto): crypto_box 0.9.1, crypto_secretbox 0.1.1, x25519-dalek 2.0.1, salsa20 0.10.2 (`hsalsa::<U10>`), hkdf 0.12.4, sha2 0.10.9, hmac 0.12.1, ed25519-dalek 2.2.0, serde_json, hex, base64 0.22. Pinned in `Cargo.lock`.

## Evidence
`cargo test` (exit 0):
```
running 5 tests
test upstream_crosscheck ... ok
test e2ee_v2_relay ... ok
test e2ee_v2_direct ... ok
test device_proofs ... ok
test relay_host_proof ... ok
test result: ok. 5 passed; 0 failed
```
One test per vector file (`tests/vectors.rs`); helpers in `src/lib.rs`. Every assertion is a hex/base64 equality against the vector, byte for byte:
- **e2ee-v2-relay / e2ee-v2-direct**: X25519 public keys derive from the secrets; raw X25519 equals `x25519RawHex` from both sides; `nacl.box.before` (= X25519 + HSalsa20 via `salsa20::hsalsa`) equals `deriveSharedKeyHex` and differs from raw; cross-checked that `crypto_box::SalsaBox` encrypts identically to `crypto_secretbox` under that key. Transcript (1347 B, 24 fields built from the hello/ready JSON, canonical-base64 re-encode enforced; direct transport = zero-length relay-host-id and absent key) equals `transcript.hex`; SHA-256 equal; salt, info, 96-byte HKDF okm, both direction keys and sessionId equal. All 6 frames (3 per direction, counters 0..2, text+binary): header, nonce, mac, ciphertext, `frameHex` and base64 wire text equal; receiver accepts and recovers payload. All 7 rejections rejected, including the out-of-order counter-2-while-expecting-1 (and replay, early, reflection, kind confusion, tamper, truncation) — nonce and 42-byte header compared before and after decryption.
- **device-proofs**: Ed25519 key from the seed (`SigningKey::from_bytes`, standard seed expansion) gives the vector public key and the 64-byte secret; all 4 purposes produce the identical deterministic detached signature (hex and base64); each verifies, and fails under another purpose; the transcript hash equals the relay case hash.
- **relay-host-proof** (2 cases): 16-field transcript (with absent `previousGeneration` as zero-length handled), base64url, challenge plaintext, `crypto_box` ciphertext (relay ephemeral sk → host pk, nonce = challengeNonce) equal hex/base64 and message fields; host opens it with host sk + relay ephemeral pk and recovers the plaintext; a wrong key fails; HMAC-SHA256 mac input and proof equal hex/base64.
- **upstream-crosscheck**: upstream fixture transcript, hash, both keys and sessionId (injected 0x05 secret used directly as HKDF IKM) and upstream's framing-test frame reproduced.

## Verdict
**S3 Rust half: GO.** Rust reproduces all 5 vector files byte for byte; no vector failed or had to be excluded. S8(a): yes, `crypto_box` (SalsaBox) reproduces the host challenge box, and the v2 transcript is reproduced by a ~40-line hand-written encoder. Note: HKDF IKM must be the HSalsa20-hashed key (box_before), not raw X25519 — a plain `x25519-dalek` secret would not match (asserted).

## Follow-ups
- Real mobile build still needed to confirm v2-only is accepted end to end (T7).
- Port `src/lib.rs` into the production crate behind a handshake type; keep a hook for a future ephemeral host key (v3), see ../RESULT.md.
- Production code should use constant-time comparisons and zeroize secrets (spike does neither), and enforce 30 s skew / 10 s window checks of the host-proof (vectors only provide `hostNowForSkewCheck`).

## Gaps
- Vectors generated from TS by the same author; a bug in an interpretation shared by both would not be caught except via the upstream-crosscheck fixtures (which pass). Mobile (React Native) code path not exercised.
- Receiver counter bookkeeping across multiple frames is exercised via per-frame `expectedCounter`, not a stateful session object.
- Skew/window validation, the sealed `e2ee_auth` payload and JSON key-set validation of hello/ready are not implemented.
- Scratch: `target/` under this dir (git-ignored by spikes/.gitignore); no processes left running.
