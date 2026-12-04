# Spike 3 — E2EE v2 golden vectors (generated from pinned Orca 8e2fc87)

Throwaway. `pnpm install && pnpm gen` runs `gen-vectors.ts`, which **imports the real pinned Orca modules** from `../.upstream/orca` (tsx; `tsconfig.json` only maps `tweetnacl`, `@noble/hashes`, `zod` to this dir's `node_modules` because the upstream checkout has none), asserts every vector against upstream's own fixtures/tests and real client/desktop session classes, then writes `vectors/*.json`. Output is deterministic (re-run gives identical sha256).

All byte strings are lowercase hex unless the key says `B64`/`Base64` (standard padded base64) or `Base64url`. `u32`/`u64` are big-endian. Fixed inputs are patterns (`seq(n)` = bytes n, n+1, ... mod 256), **test keys only, never real**.

## Files
| file | content |
|---|---|
| `vectors/e2ee-v2-relay.json` | full v2 handshake + schedule + frames, `transport=relay` (context carries `relayHostId`) |
| `vectors/e2ee-v2-direct.json` | same inputs, `transport=direct` (no `relayHostId` key; empty string in transcript) |
| `vectors/device-proofs.json` | Ed25519 `orca-device-proof/v1` signatures (auth/redeem/register/share-send) over the relay case transcript hash |
| `vectors/relay-host-proof.json` | relay host-proof transcript, challenge box, HMAC proof (2 cases) |
| `vectors/upstream-crosscheck.json` | upstream's own fixture/test values reproduced by the same code |

## e2ee-v2-*.json
- `inputs`: `hostSecretKeyHex`/`hostPublicKeyHex` (static NaCl box X25519 key), `clientSecretKeyHex`/`clientPublicKeyHex` (ephemeral client key), `clientNonceHex`, `desktopNonceHex` (32 B each), `relayHostId` (= `base64url(sha256(hostPub))[:16]`, `null` for direct).
- `messages.hello|ready`: exact JSON objects; `helloJson`/`readyJson` are the `JSON.stringify` strings (key order is irrelevant on the wire: validation sorts keys and requires the exact key set; `relayHostId` required iff transport=relay and must match `^[A-Za-z0-9_-]{16}$`). Public keys/nonces are standard padded base64 of 32 bytes and must re-encode canonically.
- `sharedSecret`: `x25519RawHex` = plain X25519(client_sk, host_pk); `deriveSharedKeyHex` = `nacl.box.before` = HSalsa20(key=raw, input=16 zero bytes, constant `"expand 32-byte k"`). **The HKDF IKM is `deriveSharedKeyHex`, not the raw X25519 output.** Rust: `crypto_box::SalsaBox::new(&pk,&sk)` / `crypto_secretbox` key from `crypto_box::...::precompute`, or X25519 then `salsa20::hsalsa::<U10>(raw, zero16)`.
- `transcript.hex`: concatenation of 24 fields, each `u32(len(name)) || name(ascii) || u32(len(value)) || value`, in this order (values: `utf8` string, `u32`, raw bytes, or list):
  `domain`=`orca-mobile-e2ee/v2/transcript`; `mobile-to-desktop.{type, version(u32), client-public-key, client-nonce, capabilities.framing, capabilities.payload-kinds, context.protocol, context.initiator, context.responder, context.transport, context.relay-host-id}`; `desktop-to-mobile.{type, version(u32), desktop-public-key, client-nonce-echo, desktop-nonce, selection.framing(u32), selection.payload-kinds, context.protocol, context.initiator, context.responder, context.transport, context.relay-host-id}`.
  `capabilities.framing` = `u32(count) || u32(each)`; `payload-kinds` = `u32(count) || for each: u32(len) || utf8`. Direct transport encodes relay-host-id as a zero-length value.
  `transcript.sha256Hex` is the transcript hash (also sent as base64 in `e2ee_auth.transcriptHashB64`).
- `keySchedule`: `salt = SHA256("orca-mobile-e2ee/v2/salt\0" || clientNonce || desktopNonce)`; `info = "orca-mobile-e2ee/v2/session\0" || transcriptHash`; `okm96 = HKDF-SHA256(ikm=deriveSharedKey, salt, info, L=96)`; split `[0..32)=mobileToDesktopKey`, `[32..64)=desktopToMobileKey`, `[64..96)=sessionId`.
- `frames[]` (3 per direction, counters 0,1,2; mixed text/binary): `plaintextHeaderHex` = `sessionId(32) || dirByte(1: m→d=0,d→m=1) || kindByte(1: text=0,binary=1) || counter u64be` (42 B); `nonceHex` (24 B) = `sessionId[0..12) || 0x02 (frame version) || dirByte || kindByte || 0x00 || counter u64be`; secretbox plaintext = header || payload; `macHex` (16) + `ciphertextHex` = XSalsa20-Poly1305 `crypto_secretbox(key by direction, nonce)`; `frameHex` = `nonce || mac || ciphertext` (binary frame = these raw bytes; text frame on the wire = standard base64 of them, `wireTextBase64`). Counters are per direction, start at 0, increment per accepted frame.
- `rejections[]`: each must make the receiver return reject (null): out-of-order gap (ctr 2 while expecting 1), replay, early, reflection (wrong direction), kind confusion, tamper, truncation (< 24+16+42 = 82 bytes). `expectedCounter`/`direction`/`payloadKind` are the receiver's expectation; the receiver key is that direction's key. Nonce/header comparison happens before and after decryption.

## device-proofs.json
`message = utf8("orca-device-proof/v1") || 0x00 || utf8(purpose) || 0x00 || transcriptHash(32)`; signature = Ed25519 detached (deterministic) with the key from `deviceSeedHex` (tweetnacl `sign.keyPair.fromSeed`; `deviceSecretKey64Hex` = seed||pub). Proofs bind to purpose: verifying with another purpose fails (asserted).

## relay-host-proof.json (cloud/packages/relay-contract/src/host-proof-transcript.ts)
- `transcriptHex`: 16 fields `u32(len(name))||name||u32(len(value))||value`: `protocol`=`orca-relay-host-proof/v1`, `version`=`01`, `relayOrigin`, `relayEphemeralPublicKey`(32), `challengeNonce`(24), `challengeId`, `issuedAt`(u64 ms), `expiresAt`(u64 ms), `userId`, `profileId`, `organizationId`, `relayHostId`, `hostPublicKey`(32), `assignmentEpoch`(u64), `previousGeneration` (u64, or ZERO-length when absent), `resumeRequested` (1 byte 0/1).
- `challengePlaintextHex` = `"orca-relay-host-challenge/v1\0" || u32(len(transcript)) || transcript || challengeSecret(32)`.
- `challengeBox`: `nacl.box(plaintext, nonce=challengeNonce, host_pk, relay_ephemeral_sk)` (Curve25519-XSalsa20-Poly1305, i.e. crypto_box with HSalsa20 precompute); sent as base64 in `hostChallengeMessage`.
- `macInputHex` = `"orca-relay-host-proof/v1\0ack\0" || transcript`; `proofHex` = HMAC-SHA256(key=challengeSecret, macInput); `proofB64` is what the host returns in `host-challenge-ack`. Host-side acceptance additionally checks all 16 transcript fields against its own context plus clock skew (30 s) and window (<=10 s) — `hostNowForSkewCheck` is the host clock used.
