# Spike 02 — Rust host registration (T4 / S2)

Run 2026-12-02, Rust cargo 1.100.1, macOS arm64. Throwaway; nothing committed. Relay: unmodified pinned Orca `8e2fc87` exactly as spike 01 (`run-relay.sh`, `src/issuer.mjs` used as-is, read-only); relay data dir `data/relay` (git-ignored, under this spike).

## Question (spec S2)
"2. **Rust registration.** A Rust client registers, receives a frame and heartbeats against the spike relay."

## Verdict: **S2 GO**
A Rust host (no Node in the protocol path; Node is only the issuer CLI, as intended) registered against the unmodified relay with our own ES256 issuer: control-socket hello, host-proof challenge/response, became active (`host-hello-ack`), received relay frames (`invite-created`, plus `ping` ×2), answered pings across two 15 s intervals, did `auth-refresh` with a fresh issuer token (socket stayed open and kept pinging for 30 s afterwards), and rebound to the same control session with the in-memory resume secret. Host-proof implementation reproduces `spikes/03-e2ee-vectors/vectors/relay-host-proof.json` byte for byte (transcript, challenge plaintext, NaCl box ciphertext, MAC input, proof).

## Layout
- `src/proof.rs` — transcript builder, challenge plaintext, `crypto_box::SalsaBox` open, HMAC-SHA256 proof, and the desktop host's validation (all 16 fields, 10 s window, expiry consistency, 30 s skew, `relayOrigin` byte equality with the dialled `cellUrl`). 2 unit tests against the vector file.
- `src/main.rs` — host client (`tokio`, `tokio-tungstenite` rustls, `reqwest` for `/v1/assign`, issuer CLI via `node`).
- Crates: crypto_box 0.9.1 (RustCrypto, XSalsa20-Poly1305 SalsaBox), hmac 0.13, sha2 0.11, getrandom (host key), base64, serde_json. No custom crypto.
- `evidence/`: `cargo-test.txt`, `run1-register-rebind.txt`, `run2-after-relay-restart.txt`. `data/` (host key 0600, logs, pids) is git-ignored scratch.

## Exact commands
```
. "$HOME/.cargo/env"
cd spikes/02-rust-registration
cargo test                                   # 2 passed (vector round trip + negatives)
cargo build
mkdir -p data/relay
node ../01-relay-identity/src/issuer.mjs serve &                 # JWKS 127.0.0.1:18081
../01-relay-identity/run-relay.sh "$PWD/data/relay" &            # relay 127.0.0.1:18080, SQLite in data/relay
curl -i 127.0.0.1:18080/ready                                    # 200 {"ok":true}
./target/debug/host-register --rebind                            # run 1: register, 2 pings, refresh, rebind (~65 s)
# restart relay (kill, run-relay.sh again on same data dir)
./target/debug/host-register --stale-secret                      # stale resume secret after restart
./target/debug/host-register --pings 1                           # fresh start after restart
# stop issuer + relay
```
Prerequisite: `spikes/01-relay-identity/setup.sh` has been run (work/cloud + keys exist).

## Evidence
- `cargo test`: `2 passed; 0 failed` (`evidence/cargo-test.txt`). Case 1 (`previousGeneration=6, resumeRequested=true`) and case 2 (no previous generation) match for transcript, plaintext, box ciphertext, MAC input, proof hex/base64. Negative tests: wrong origin (trailing slash), epoch, `resumeRequested`, `previousGeneration`, corrupted ciphertext (`challenge box did not open`), clock skew ±, wrong challengeId — all rejected with the failing field named.
- Run 1 (`evidence/run1-register-rebind.txt`), relayHostId `FvN_-trtOI28ZP-9`:
  - `POST /v1/assign 200 epoch=1`, `ws upgrade 101`, `host-challenge validated`, `host-hello-ack (ACTIVE) generation=1`.
  - `auth-refresh` with a fresh 600 s token sent at 0.2 s; no close; `invite-created` received (a relay-originated frame beyond heartbeats; token redacted in logs).
  - `ping -> pong` at 15.2 s and 30.2 s (two intervals); socket still open at 31.7 s, i.e. > 30 s after refresh, so refresh succeeded (a changed-identity refresh would close 4401, per spike 01).
  - Rebind (session 2): `assign(reconnect=true)` 200, `host-hello resume=true` with `previousGeneration=1` + `controlResumeSecret` from session 1 → challenge validated with `resumeRequested=true` → `host-hello-ack generation=1` (unchanged), 2 more pings. This closes the spike-01 gap "rebind with a valid controlResumeSecret while the relay stays up was not exercised".
- Run 2 (`evidence/run2-after-relay-restart.txt`), relay killed and restarted on the same SQLite dir:
  - Sending the old `controlResumeSecret` + `previousGeneration` → relay answers a challenge with `resumeRequested=false`; the Rust host rejects it: `host-challenge REJECTED transcript:resumeRequested`.
  - Fresh start without secret (after the assign rate-limit window) → active, `generation=1`, ping answered.

## What the Rust host must do differently from the Node client
1. **Secret/generation are in-memory only and valid for one relay process.** Never persist `controlResumeSecret`/`generation` across a host or relay restart. Only send them when reconnecting on the same relay process after a dropped socket; if the relay refuses the rebind (challenge `resumeRequested=false`, which the host check surfaces as `transcript:resumeRequested`), drop the secret and `previousGeneration` and retry a plain hello. This must be an explicit fallback in the reconnect loop, not an error; the Node client's `resumeRequested = Boolean(secret)` has no such fallback (spike 01 note). (`--stale-secret` only reads `data/last-session.json` to demonstrate this; production code must not persist it.)
2. **`relayOrigin` expectation** = the exact `cellUrl` string dialled (`http://127.0.0.1:18080`, no slash). Compare bytes, never normalise.
3. **Mint a fresh token for every dial and every refresh**; mint 60–120 s before `exp`; keep identity claims identical (sub/prof/org/relayHostId) or the relay closes 4401. Here the issuer CLI is spawned per mint (≈50 ms); production should call an in-process signer or a service.
4. **Do not log** tokens, invite tokens, resume secrets, leases (the spike prints none).
5. `assign` returns 503 `host-rate-limited` when called twice within ~10 s; the client has a 10 s backoff loop (observed in run 2: waited out manually before the fresh start).
6. Reply to relay `ping` with `{"type":"pong","t":<same t>}`; WebSocket-level pings are handled by the library. Not advertised: `client-keepalive-v1` (relay then keeps pinging every 15 s).
7. `previousGeneration` is a u64 in the transcript (8 bytes) and an empty field when absent; `organizationId` is the empty string when the claim is absent.

## Not verified / gaps
- Loopback HTTP only, no TLS: `wss://` via rustls is compiled in (`tokio-tungstenite` `rustls-tls-webpki-roots`, reqwest `rustls`) but untested against a TLS relay; the `relayOrigin`/`cellUrl` exactness behind a TLS terminator remains reasoned from source (spike 01).
- Rebind was tested after a clean socket close; abrupt TCP loss and the relay's session-expiry timing for rebind were not tested.
- Rust did not exercise the data leg (`/v1/host/data/<connId>`), device-credential install or phone splices; those are EPIC-1 scope.
- No RED run was captured for the unit tests (they passed on first compile after a borrow-checker fix); the negative tests provide the mutation evidence.
- The 60-s-before-exp refresh timing and `authorization_expired` drain were not re-run in Rust (identical wire messages to spike 01).
- Process cleanup: issuer and relay stopped (`pgrep`/`lsof` clean for ports 18080/18081). Scratch under this spike (`data/`, `target/`) is git-ignored by `.gitignore`; no scratch outside the spike dir.

## Follow-ups
- EPIC-1: reconnect state machine with explicit `rebind → fresh hello` fallback and assign backoff; in-process token source; TLS run against a real origin.
- Reuse `proof.rs` and the vector test as the seed for the production host-proof module.
