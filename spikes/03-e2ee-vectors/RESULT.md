# Spike 3 (T2) — E2EE v2 golden vectors from pinned TypeScript

Pins: Orca `8e2fc87` (`spikes/.upstream/orca`). Spec: S3 + S8(spike 3). Scope of this task: **TypeScript vector generation only**. The Rust reproduction (T5) is not done, so the second half of S3 ("a Rust prototype reproduces them byte for byte") is **still open**.

## Questions
- **S3** "3. **E2EE v2 vectors.** Golden vectors for handshake, key schedule, counters and framing generated from the pinned TypeScript; a Rust prototype reproduces them byte for byte. Confirms v2-only is viable with the current mobile transport."
- **S8/spike 3 (a)** "does Rust `crypto_box` reproduce the host challenge and the v2 transcript byte for byte"
- **S8/spike 3 (b)** "is the lack of host-key forward secrecy acceptable or do we need an ephemeral host key signed by the identity key (which would change the wire)."

## Commands run (cwd `spikes/03-e2ee-vectors`)
```
pnpm install          # tweetnacl 1.0.3, @noble/hashes 1.8.0, zod 4.6.7, tsx 4.23.15 (versions = upstream package.json); pnpm warns "Ignored build scripts: esbuild" (harmless, tsx works)
pnpm add zod@4.6.7    # relay-http-client.ts (deriveRelayHostId) imports zod
npx tsx --tsconfig tsconfig.json gen-vectors.ts      # == pnpm gen ; prints "OK: all assertions passed"
shasum -a 256 vectors/*.json   # run twice: identical => deterministic
```
Node v24.22.3, pnpm 12.18.0. No servers started. Upstream sources only imported, never modified.

## Evidence
Real modules imported (no reimplementation): `e2ee/mobile-e2ee-v2-contract.ts` (validate + `encodeMobileE2EEV2Transcript`), `e2ee/node/mobile-e2ee-v2-node-key-schedule.ts` (desktop path) **and** `e2ee/paired-e2ee-v2-key-schedule.ts` (@noble, mobile/web path), `e2ee/mobile-e2ee-v2-framing.ts`, `e2ee/node/e2ee-crypto.ts`, `pairing/device-key-proof.ts`, `cloud/packages/relay-contract/src/host-proof-transcript.ts`, `main/runtime/mobile-cloud-relay/control-channel/relay-host-proof.ts` (real host-side `answerRelayHostChallenge`), `rpc/mobile/e2ee/mobile-e2ee-v2-desktop-session.ts` and `PairedE2EEV2ClientSession` (full client↔desktop round trip with fixed key/nonces).

Assertions that all passed in the generator:
1. Node (`hkdfSync`) and noble key schedules produce identical 96 bytes + hash (both mobile and desktop paths agree).
2. Real `PairedE2EEV2ClientSession.create({clientKeyPair, clientNonce})` emits exactly our `hello`; real `DesktopMobileE2EEV2Session.create` emits exactly our `ready`; client/desktop transcript hashes agree; real client/desktop sealed frames equal our vector frames (c→d #0,#1; d→c #0) and open on the peer.
3. Upstream fixtures reproduced: `mobile-e2ee-v2-fixtures.ts` (transcript length 1347, transcript hash `ca6385f8…a168e3`, both keys, sessionId) and `mobile-e2ee-v2-framing.test.ts` counter-0 nonce `080808080808080808080808020000000000000000000000`; `relay-contract/src/contract.test.ts` host-proof transcript base64url reproduced byte for byte (see `vectors/upstream-crosscheck.json`). `mobile/rpc-foundation/goldens/*` are RPC UI-state goldens (names like `session-startup-…`, `transport-pairing-race-…`), **not** crypto vectors; nothing to cross-check there.
4. Relay-side expected proof (`createHmac` as in `cloud/apps/relay/src/connections/host-session-registry.ts:1673`) == proof the real host code returns; a wrong host key cannot open the box (returns null).
5. Rejections: gap (ctr 2 expecting 1), replay, early, reflection, kind confusion, tamper, truncation all return null. Device proof for one purpose fails to verify under another.

Gap in upstream fixtures worth noting: upstream's fixture injects a literal `0x05` shared secret, so upstream pins only transcript+HKDF, **not** the DH step and **not** frame bytes (framing test is round-trip plus one nonce). Our vectors add the DH step, sealed frame bytes for both directions, device proofs and host-proof MAC/box.

### What `deriveSharedKey` is
`nacl.box.before(peerPublicKey, ourSecretKey)` (desktop/CLI: `shared/remote-runtime/e2ee/node/e2ee-crypto.ts:13-15`; mobile: `mobile/src/transport/encryption/e2ee.ts:26-28`; used at `paired-e2ee-v2-client-session.ts:72-77` and `rpc/mobile/e2ee/mobile-e2ee-v2-desktop-session.ts:63`). tweetnacl: `crypto_box_beforenm` = `crypto_scalarmult` then `crypto_core_hsalsa20(k, zero16, s, sigma)` (`node_modules/tweetnacl/nacl-fast.js:1386-1390`). Verified in the generator: `deriveSharedKey != X25519 raw` (raw `0b7480da…5e09` vs `5cc5d6db…28ff`) and `deriveSharedKey == HSalsa20(raw, 0^16, "expand 32-byte k")` using tweetnacl's `lowlevel.crypto_core_hsalsa20`; `node:crypto` X25519 equals `nacl.scalarMult`. So the HKDF IKM is the **HSalsa20-hashed** X25519 secret. A Rust impl using plain `x25519-dalek` shared secret will NOT match; use `crypto_box` precompute (`SalsaBox`/`PublicKey`+`SecretKey`→ shared key) or X25519+`salsa20::hsalsa`.

## Go / no-go
- **S3 vectors generated from pinned TS: GO (done).** 5 JSON files, deterministic, every field documented in `README.md`.
- **S3 "Rust reproduces byte for byte": NOT YET VERIFIED** (needs T5; no Rust installed). Nothing seen that blocks it: only primitives are X25519+HSalsa20 (`crypto_box`), XSalsa20-Poly1305 (`crypto_secretbox`), HKDF-SHA256, SHA-256, HMAC-SHA256, Ed25519 (all RustCrypto/dalek), plus hand-written length-prefixed encoders.
- **S3 "v2-only viable with current mobile transport": GO on paper.** The desktop session (`mobile-e2ee-v2-desktop-session.ts:40-90`) and mobile client (`PairedE2EEV2ClientSession`) speak only `e2ee_hello`/`e2ee_ready` v2 with exact-key-set validation; the Rust host only needs the desktop (responder) half: validate hello, pick 32-byte desktop nonce, echo context, derive schedule, seal/open frames. Caveat: this task did not run any real mobile build; confirmation that mobile works against a v2-only host rests on source reading (mobile primitives wire the same `deriveV2KeySchedule`/`openSecretbox` at `mobile/src/transport/encryption/mobile-paired-e2ee-primitives.ts`). Legacy v1 (`e2ee-channel.ts` `sealLegacy*`) is not needed by this reading — **not verified that the mobile app never falls back to v1**; T5/T7 should confirm.
- **S8(a) Rust `crypto_box` reproduces host challenge and transcript: NOT YET VERIFIED**; vectors exist (`relay-host-proof.json`: transcript, nacl.box ciphertext with fixed nonce/ephemeral key, HMAC). Challenge box is plain `nacl.box` (`host-session-registry.ts:1672`) so `crypto_box::SalsaBox` should match.
- **S8(b) forward secrecy: ACCEPTABLE for v1 as a documented residual risk, with a clean additive upgrade path; recommend recording it in ADR-0009 (owner review).** Reasoning below.

## Forward secrecy on paper
Facts from source: client generates a fresh X25519 keypair per session (`paired-e2ee-v2-client-session.ts:41`); host key is a persisted static NaCl box key (`rpc/server/pairing/e2ee-keypair.ts:30-55`); the QR pins the host public key and the client rejects a `ready` whose key differs (`acceptReady`: `equalBytes(handshake.desktopPublicKey, pinned)`); `e2ee_auth` (deviceToken or device-key proof) travels *inside* the channel; salt, info and transcript are derived from public values (nonces, keys, context), so they add no secrecy.

Session secret = HKDF(HSalsa20(X25519(c_eph_sk, h_static_pk))), i.e. `DH(c_eph, h_static)`.

**If the static host secret `h_sk` leaks** (and the attacker has recorded traffic: relay operator, network observer, anyone who captured the relay stream — the relay sees `hello`, `ready` and every ciphertext frame):
- Past sessions: for every recorded handshake the attacker reads `c_pub`, both nonces and context from the cleartext `hello`/`ready`, computes `DH(h_sk, c_pub)`, reruns the public schedule and obtains both direction keys and sessionId ⇒ decrypts **all** past recorded sessions of that host key, including RPC content, snapshots, and the sealed `e2ee_auth` messages (so device bearer tokens in token auth are exposed; replayable until revoked — token lifetime not checked).
- Future: attacker can impersonate the host to any phone pinned to that key (the phone's only host authentication is possession of `h_sk`); they can also answer the relay host-proof challenge (it opens with `h_sk`), limited by the relay JWT.
- A leak of one *client ephemeral* secret exposes only that one session (the key is discarded per session; the pinned host key is public). A leak of the paired device key / token exposes impersonation of that device but no recorded traffic (those keys are not in the schedule).
- So forward secrecy holds against client compromise, not against host-key compromise. This is the only gap; the nonces and transcript do not rescue it.

**Ephemeral-host-key variant — what changes on the wire** (design proposal, not tested):
1. Cheapest: Noise-NK-style, no new key type. `ready` additionally carries `desktopEphemeralPublicKeyB64` (32 B, fresh per session, secret destroyed after handshake). IKM = `DH(c_eph, h_static) || DH(c_eph, h_eph)` (the `es`/`ee` pair; host authentication stays implicit through the static `es`, so no signature is needed and the QR/pairing offer and X25519 identity are unchanged). Transcript gains `desktop-to-mobile.desktop-ephemeral-public-key`. Past sessions then need `h_eph_sk`, which never persisted ⇒ forward secrecy against later `h_sk` leak.
2. The proposal in the audit ("ephemeral host key signed by the identity key"): `ready` carries the ephemeral key plus `identitySignatureB64` over the hello/transcript with a long-term **Ed25519** identity key (X25519 box keys cannot sign, `host-challenge-envelope.ts:1`), the QR must pin that Ed25519 key (offer format change), IKM = `DH(c_eph, h_eph)`. Larger change, adds a signature primitive, and still needs the new field in the transcript.
Either way `validateMobileE2EEV2Handshake` requires the exact key set for `ready` (`mobile-e2ee-v2-contract.ts:55-65`) and the framing/capability negotiation is fixed (`framing:[2]`), so it is **not backward compatible with the unmodified Orca mobile client**: it needs a new version (`v:3`) or a negotiated capability on a forked mobile transport; RTT count unchanged (hello → ready). Since the plan reuses Orca's mobile app unmodified, this is a v2+ item, not an MVP item.

Mitigations available without a wire change: keep `h_sk` out of reach (OS keychain / 0600 file plus the same-user threat model already accepted), offer "re-pair/rotate host key" (rotates `relayHostId` too and invalidates the pin), shorten device-token lifetime or prefer the device-key proof over bearer tokens (a leaked host key then exposes recorded content but not a replayable credential), and avoid long-lived sensitive plaintext in recorded sessions.

## Open follow-ups for the Rust part (T5)
- Reproduce, in order: X25519+HSalsa20 shared key; transcript bytes; salt/info/HKDF split; nonce/header; `crypto_secretbox` frames both directions; rejections; Ed25519 proofs; host-proof transcript, `crypto_box` challenge (open the vector's box with the host key; seal with relay ephemeral key), HMAC proof.
- Confirm Rust base64 strictness matches canonical-padded decoding (re-encode and compare), and the 42-byte header equality check after decryption.
- Decide ADR-0009 residual-risk wording on forward secrecy; decide whether to carry an `ephemeral host key` hook in our Rust handshake type so v3 can be added.
- Test with a real mobile build that v2-only is accepted end to end (T7).

## Could not verify
- Rust parity (no Rust). Real-device/mobile behavior and any v1 fallback in the mobile app. Relay behaviour end to end (spike 1). Device token lifetime. `h_sk` storage permissions beyond reading `e2ee-keypair.ts`.
- Vector inputs are patterned test keys; all `*SecretKey*` values in the JSON are synthetic and safe to commit (`keys/` unused).
- I ran one `rm` on my own temporary probe file `t.ts` inside the spike dir before reading the no-delete rule; the only other removal was my own empty `keys/` dir (unused).

## Reproduce
```
cd spikes/03-e2ee-vectors && pnpm install && pnpm gen
```
