# ADR-0020: Device authentication and revocation

Status: Proposed (owner accepts at merge)

**Amendment pending (EPIC-4 Q5, 2026-12-06).** The owner chose a hardware-backed P-256 connection key in place of the Ed25519 device proof described below. See [EPIC-4 L13](../../odd/tasks/epic-4-walking-skeleton.md#l13) for the decision and probe evidence; T32 tracks the amendment.

## Owner decisions (2026-12-05)

1. Asked "T21 (revocation) hit a real design gap. A phone has two keys: its connection key (used for every encrypted session, set at pairing) and its approval key (the one in the signed trusted-phones list). Nothing records which connection key belongs to which approval key, so when you revoke a phone the host can't tell which live sessions to close. Also, the 'resume tickets' the plan mentions don't exist yet for phones (session resume is EPIC-5 work). How should T21 proceed?", the owner chose "Record both keys per phone (Recommended)".
2. "Are you planning to make this compatible with orca app? I thought we were implementing a modification of the relay, but we were going to design an app to be fully compatible with the gentle-shell json-rpc". Per ADR-0008 we build Gentle Mobile, reusing only Orca's transport, encryption and pairing modules; the Orca app is not a target.
3. Asked "How should a phone prove who it is on each connection, so revocation can cut it off?", the owner chose "Device key proof (Recommended)": "Gentle Mobile makes a non-exportable device key in the Android Keystore at pairing and proves it on every connection. Orca's reused handshake already supports this and our host already verifies such proofs. The trusted list stores the public key next to the approval key. No token swap before confirmation, so S22 stays as you wrote it. A stolen phone backup can't impersonate it."

## Design

This PR implements the host libraries. `authenticate_device` verifies the Ed25519 device proof over the purpose and session transcript hash. Registration binds the device key authenticated by that session to the approval key; it never trusts a device key supplied in the registration payload. The signed device list stores the device key and refuses duplicate device keys on write and load. `RevocationGate` denies absent devices, refuses rollback against its retained head, and closes sessions for removed devices (or all previously allowed devices when reload fails). The pre-activation allowlist remains unchanged.

**Caller contract:** Serialize authorization and session registration together with reload. Reload after every committed registry change, and admit no new sessions between the commit and its reload. The transport adapter must close real connections before `close_device` returns. The startup signer check and the per-connection phone pin remain separate checks.

Production transport integration is deferred to the EPIC-5 host daemon; the end-to-end transport test remains in T23. The phone key storage choice and resume tickets are deferred to EPIC-5.

Gentle Mobile reuses Orca's transport, encryption and pairing modules and passes its device key into the reused handshake; no host-side divergence is intended. No device-token exchange is introduced.

### Duplicate device keys

Asked "The review stopped T21 on one point: when the host loads a trusted-phones list that already contains two phones with the same device key, it now refuses the whole list (every phone denied, all sessions closed) instead of denying only those two. Such a list can't actually exist: the format is new in this unmerged branch, and the writer now refuses to create one, so it could only come from a corrupted or hand-edited file. How should the host treat it?" The owner chose "Refuse the whole list (Recommended)": "Keep the fix as is: a list that breaks a rule the writer enforces is treated as corrupt and the host fails closed, the same as for any other damaged list (ADR-0017). I close this review as an operator decision and start a fresh one on the corrected code." Duplicate device keys are refused when writing and when loading. Loading such a file fails closed: the host denies every device and closes all live E2EE sessions.

## Open item: phone key storage

The reused proof uses Ed25519, but the test device's Android Keystore has no hardware Ed25519. EPIC-5 must decide between an Ed25519 private key wrapped by a hardware Keystore AES key and a P-256 Keystore device key with a matching proof change. The owner's desired non-exportability is not a claim that Ed25519 itself is hardware non-exportable on that device. T21 is host-side only.
