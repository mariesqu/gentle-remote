# ADR-0020: Device authentication and revocation

Status: Proposed (owner accepts at merge)

**Amendment 1 is accepted, effective at merge.** See [EPIC-4 L13](../../odd/tasks/epic-4-walking-skeleton.md#l13) for Q5 and the probe evidence, and [Amendment 1](#amendment-1-2026-12-07-epic-4-q5-p-256-connection-device-proof) for the design and the owner's follow-up decisions.

## Owner decisions (2026-12-05)

1. Asked "T21 (revocation) hit a real design gap. A phone has two keys: its connection key (used for every encrypted session, set at pairing) and its approval key (the one in the signed trusted-phones list). Nothing records which connection key belongs to which approval key, so when you revoke a phone the host can't tell which live sessions to close. Also, the 'resume tickets' the plan mentions don't exist yet for phones (session resume is EPIC-5 work). How should T21 proceed?", the owner chose "Record both keys per phone (Recommended)".
2. "Are you planning to make this compatible with orca app? I thought we were implementing a modification of the relay, but we were going to design an app to be fully compatible with the gentle-shell json-rpc". Per ADR-0008 we build Gentle Mobile, reusing only Orca's transport, encryption and pairing modules; the Orca app is not a target.
3. Asked "How should a phone prove who it is on each connection, so revocation can cut it off?", the owner chose "Device key proof (Recommended)": "Gentle Mobile makes a non-exportable device key in the Android Keystore at pairing and proves it on every connection. Orca's reused handshake already supports this and our host already verifies such proofs. The trusted list stores the public key next to the approval key. No token swap before confirmation, so S22 stays as you wrote it. A stolen phone backup can't impersonate it."

## Design

*Amendment 1 supersedes the Ed25519 authentication and handshake-integration details below and moves the connection-key storage choice into EPIC-4. The registration binding, revocation, caller contract and fail-closed duplicate rule remain in force. Resume tickets are unchanged.*

This PR implements the host libraries. `authenticate_device` verifies the Ed25519 device proof over the purpose and session transcript hash. Registration binds the device key authenticated by that session to the approval key; it never trusts a device key supplied in the registration payload. The signed device list stores the device key and refuses duplicate device keys on write and load. `RevocationGate` denies absent devices, refuses rollback against its retained head, and closes sessions for removed devices (or all previously allowed devices when reload fails). The pre-activation allowlist remains unchanged.

**Caller contract:** Serialize authorization and session registration together with reload. Reload after every committed registry change, and admit no new sessions between the commit and its reload. The transport adapter must close real connections before `close_device` returns. The startup signer check and the per-connection phone pin remain separate checks.

Production transport integration is deferred to the EPIC-5 host daemon; the end-to-end transport test remains in T23. The phone key storage choice and resume tickets are deferred to EPIC-5.

Gentle Mobile reuses Orca's transport, encryption and pairing modules and passes its device key into the reused handshake; no host-side divergence is intended. No device-token exchange is introduced.

### Duplicate device keys

Asked "The review stopped T21 on one point: when the host loads a trusted-phones list that already contains two phones with the same device key, it now refuses the whole list (every phone denied, all sessions closed) instead of denying only those two. Such a list can't actually exist: the format is new in this unmerged branch, and the writer now refuses to create one, so it could only come from a corrupted or hand-edited file. How should the host treat it?" The owner chose "Refuse the whole list (Recommended)": "Keep the fix as is: a list that breaks a rule the writer enforces is treated as corrupt and the host fails closed, the same as for any other damaged list (ADR-0017). I close this review as an operator decision and start a fresh one on the corrected code." Duplicate device keys are refused when writing and when loading. Loading such a file fails closed: the host denies every device and closes all live E2EE sessions.

## Open item: phone key storage

*Superseded by the Q5 owner decision; original text retained.*

The reused proof uses Ed25519, but the test device's Android Keystore has no hardware Ed25519. EPIC-5 must decide between an Ed25519 private key wrapped by a hardware Keystore AES key and a P-256 Keystore device key with a matching proof change. The owner's desired non-exportability is not a claim that Ed25519 itself is hardware non-exportable on that device. T21 is host-side only.

## Amendment 1 (2026-12-07, EPIC-4 Q5): P-256 connection-device proof

Status: **Accepted, effective at merge**

### Owner decision record (2026-12-07)

- **Locked phone:** "Yes, reconnect while locked (Recommended)".
- **Signature form:** "Phone normalizes, Mac accepts only low-S (Recommended)".
- **Key attestation:** "Yes, verify attestation at pairing (Recommended)".

### Connection key and unlock policy

Generate a non-exportable EC P-256 signing key in Android Keystore at pairing. Use StrongBox where available for this key, otherwise TEE; refuse software backing and fail pairing if neither hardware backend can generate a usable key. This is a separate key from the approval key in [ADR-0010](0010-authorization.md), with no per-use user authentication: it signs every initial connection and reconnect. The approval key remains per-use authenticated and separately attested. The Samsung probe found P-256 in TEE with per-use auth available, Ed25519 only in software, and no StrongBox; it did not validate production attestation or the proposed connection signing path.

Leave `setUnlockedDeviceRequired` off so the phone can sign reconnects while locked. Hardware non-exportability protects against copying the key, not against a process able to invoke it on a locked phone. The separate approval key still requires per-use user authentication; host revocation still cuts off read access.

### Proof and wire boundary

Sign the following exact bytes with JCA `SHA256withECDSA` on P-256; pass the message, not a precomputed ECDSA digest. This preserves the existing purpose/NUL/transcript layout in [`proofs.rs`](../../crates/e2ee/src/proofs.rs), replacing only the domain (`orca-device-proof/v1` today):

```text
ASCII("gentle-remote/v1/device-proof-p256") || 0x00 || ASCII("auth") || 0x00 || transcript_hash[32]
```

`transcript_hash` is the raw SHA-256 of the existing canonical v2 hello/ready transcript, not hex or Base64. See [`wire::transcript`](../../crates/e2ee/src/wire.rs) and [`derive_session_keys`](../../crates/e2ee/src/keys.rs). The host uses its own session hash, never one supplied by the phone. The existing purpose vocabulary is `auth`, `redeem`, `register`, `share-send`; the Gentle connection proof accepts only `auth`, including on the pairing connection. Approval-key registration binds the already authenticated connection key; it does not introduce a second connection-key proof with purpose `register`.

After v2 channel establishment and before Gentle RPC dispatch, the phone sends a Gentle application-layer connection proof (canonical Base64 of the SPKI and DER signature inside the encrypted frame). The host verifies it before associating the connection with a trusted registry entry, or with a valid pending pairing grant subject to the existing activation rules. Registration cannot substitute a payload-supplied connection key. No Ed25519 fallback, bearer-token substitute or proof algorithm negotiation. Relay admission and the E2EE v2 hello/ready encoding, key schedule and frame protection are unchanged.

### Canonical encodings

Use the DER `SubjectPublicKeyInfo` from JCA `PublicKey.getEncoded()`: require `id-ecPublicKey` with named-curve `prime256v1` and a valid uncompressed point (91 bytes total). Reject alternate point/parameter encodings, non-canonical DER and trailing bytes so one public key has one identity. Require exactly one strict DER ECDSA sequence of two positive, minimally encoded, in-range integers `r` and `s`; reject raw `r || s`, non-canonical lengths and trailing bytes. Use RustCrypto `p256` with the `ecdsa` feature for verification (and its SPKI/PKCS#8 support for parsing); use reviewed library routines, not custom crypto. Verify the selected dependency versions under ADR-0009's external crypto review before release.

The phone normalizes to low-S with a vetted ECDSA library before re-encoding strict DER, because Android Keystore does not guarantee low-S output. The host rejects high-S signatures on every platform. This removes the alternate valid signature without moving signing out of Keystore. Do not hand-roll scalar arithmetic.

### Registry and revocation

Replace the 32-byte Ed25519 value in `TrustedDevice.device_key` with the validated canonical P-256 SPKI. Use the existing signed registry writer/loader: use `GRRG` file version 2 and device-list digest tag `gentle-remote/v2/devices-list`, with a fixed 91-byte SPKI replacing the final 32-byte field of each entry. Reject the old format rather than reinterpreting bytes. The 233-byte signed record, approval-key representation, signing key and pin shape are unchanged; the signed `devices` digest covers the newly tagged list. There are no deployed devices: no migration or dual reader; regenerate development fixtures and re-pair test devices.

Apply the existing duplicate rule to canonical SPKI bytes on both write and load. A duplicate on load corrupts the whole list: deny every device and close all live E2EE sessions. Keep the caller contract above, including serialized admission and reload, and close sessions for a removed key on valid reload.

### Connection-key attestation

Require connection-key attestation at pairing through `crates/attestation`, with a separate policy from the approval key. Over the encrypted channel and before key generation, `crates/registration` issues a short-lived, single-use challenge bound to the pending pairing, its channel and the connection-key purpose. The phone returns the attestation chain with the proof; the host checks the pinned Google chain and revocation status, challenge, Gentle Mobile app ID and signing certificate, TEE or StrongBox security levels, and P-256 SIGN policy. The attested public key must match the canonical proof SPKI. Bind the connection key to the pending pairing only after both checks succeed. Fail closed on attestation or revocation-status failure, as for the approval key; do not reuse the approval challenge or relax its per-use authentication policy. Reconnects prove possession without repeating attestation.

### Orca compatibility and review

The pinned Orca `device-key-registration-contract.ts` requires a 32-byte Ed25519 key and 64-byte proof for `pairing.registerDeviceKey`. Its `paired-e2ee-client-handshake.ts` also calls `session.sealText` on device auth after ready, using the ready session's transcript hash. Gentle replaces that proof step outside the byte-identical [ADR-0021](0021-orca-module-reuse.md) snapshot; it does not pass P-256 into the Ed25519 RPC or rewrite the vendor. Keep the pinned channel and pairing primitives; seal the Gentle proof at the application layer before handing the frame to the relay. The relay forwards ciphertext and never sees the proof fields in plaintext; its routing contract and independent relay host-admission proof are unaffected. This changes endpoint authentication, not relay compatibility, and does not make the Orca app a compatible peer. The owner accepted this scoped divergence; ADR-0009's external crypto review is still required; verify live relay interoperability in the walking skeleton, not by inference from source alone.

### Vectors and consequences

T33: pin a fixture-only P-256 key (with public SPKI), v2 hello/ready transcript bytes and hash, exact message bytes and a reference low-S DER signature verified across JCA and Rust. A fresh Keystore signature need not equal the fixture signature; verify it against the actual key and same message. Reject a valid signature for the old domain, a wrong purpose, a different transcript (including replay on reconnect), or the wrong key; reject legacy Ed25519, high-S (including the high-S counterpart of the valid vector), raw/non-canonical DER, trailing bytes and truncated keys/signatures. Exercise registry round-trip, old-version refusal, duplicate SPKI rejection and revocation without weakening the approval flow.

T33 changes the host verifier, pairing and revocation key consumers, signed device-list codec, and registration flow for connection-key attestation. T34 adds the separate Keystore lifecycle and proof adapter outside the vendor snapshot, including low-S normalization and the pairing challenge exchange; reuse T21 module infrastructure where sensible and exercise real-device locked reconnect and signing. The Q5 increment for T32–T34 is **approximately 1–2 developer-days, proposed only**, pending re-measurement (including any additional attestation work); no roadmap baseline change.
