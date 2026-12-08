# Protocol design
Three independent layers: Orca relay wire contract; Orca-compatible authenticated encrypted channel (E2EE v2 only); Gentle application API. First two must match pinned upstream, not an invented protocol. Application DTOs generated from Rust with schema and TS drift checks. Version negotiation and feature discovery (`host.info`, the single name of the capability advertisement); typed errors and request IDs. Validate size, schema and authorization before dispatch. Idempotency scoped to device/session; never blindly replay mutations after disconnect.

## v1 methods and authorization
v1 has a single capability, `session.operate`, granted to a paired device for its allowlisted workspaces. Every method checks pairing state and revocation before dispatch; every method except `host.info` also checks the workspace allowlist. `host.info` needs a paired device but no allowlist check because it names no workspace.

**Pre-activation allowlist.** A device that is paired but not yet activated (no local terminal confirmation of its approval key) may call exactly two methods: `host.info` and the approval-key registration method (see [Approval-key registration](#approval-key-registration)). Every other method, including `session.list`, returns `unauthorized` and has no side effect.

| Method | v1 | Mutating | Idempotency key | Signed (device key) | Authorization |
|---|---|---|---|---|---|
| `host.info` (version, feature discovery, registry head; optional `since_counter` parameter returns the registry records with a counter greater than it, exclusive) | yes | no | no | no | paired, not revoked |
| `session.list` | yes | no | no | no | paired, not revoked; allowlisted workspaces only |
| `session.subscribe` / `unsubscribe` | yes | no | no | no | paired, not revoked; workspace allowlisted |
| `session.history` (paginated) | yes | no | no | no | paired, not revoked; workspace allowlisted |
| `session.prompt` | yes | yes | required | yes | paired, not revoked; workspace allowlisted; valid device signature |
| `session.steer` | yes | yes | required | yes | paired, not revoked; workspace allowlisted; valid device signature |
| `session.abort` | yes | yes | required | yes | paired, not revoked; workspace allowlisted; valid device signature |
| `permission.respond` | yes | yes | required; bound to request digest | yes | paired, not revoked; workspace allowlisted; valid device signature over the request digest |

`host.info` reports supported protocol versions and optional features (feature discovery) and the approved-device registry head: the head digest and counter (the head, not the full record; the full record is `head_record`, returned only when requested). Three optional request parameters extend it: `since_counter` returns the registry records with a counter greater than `since_counter` (the bound is exclusive), which is how a phone requests the records after its pin; `include_pinned` asks for the pinned record in `pinned_record`; `include_head` asks for the full head record in `head_record` ([Registry head and phone pin](#registry-head-and-phone-pin)); there is no separate registry method. **Before activation `since_counter`, `include_pinned` and `include_head` are ignored entirely, including validation:** a pending device (paired, not yet activated) gets the head only, never an error, and no records, no `pinned_record` and no `head_record`, whatever values it sends. A phone pins only after its own pairing record is appended and the device is activated, so it never needs records earlier. After activation the host returns at most the maximum records per response ([Limits and chunking](#limits-and-chunking)); a longer gap is paged by repeating the call with `since_counter` set to the last record counter verified by the phone ([`since_counter` semantics](#registry-head-and-phone-pin)). It is not a permission check; the only authorization capability is `session.operate`.

Post-v1: `session.create`, `agent.list/stop`, `git.diff`, `model.list/set`, `task.list`, plus a role matrix if roles are introduced.

## Limits and chunking
EPIC-0B spike 6 measured the bounds ([evidence](../spikes/01-relay-identity/RESULT.md)): the relay's 8 MiB frame limit bounds application payloads on the spliced data path (8 MiB passes, 8 MiB + 1 B closes the whole splice with 4408); the 1 MiB limit applies only to the host control socket. Design target is far below the ceiling: a snapshot is one frame (at most about 0.9 MiB with every cap saturated) and `session.history` is paginated at most 1 MiB per frame (a 500-message transcript can exceed 8 MiB). The host never sends an oversize frame. No single DTO may assume it fits. Concrete bounds (replay buffer length, idempotency key lifetime, max subscriptions per device, request rate, approval expiry window, nonce lifetime, maximum records per `host.info` response with pagination via `since_counter`) are fixed in EPIC-5 and recorded here.

## Connection-device proof

[ADR-0020 Amendment 1](adr/0020-device-authentication-and-revocation.md#amendment-1-2026-12-07-epic-4-q5-p-256-connection-device-proof) specifies a separate Android Keystore P-256 key backed by TEE or StrongBox. The proof is sent inside the established E2EE v2 channel before Gentle RPC dispatch. Sign with `SHA256withECDSA` over these exact bytes:

```text
ASCII("gentle-remote/v1/device-proof-p256") || 0x00 || ASCII("auth") || 0x00 || transcript_hash[32]
```

`transcript_hash` is the raw SHA-256 of the canonical E2EE v2 hello/ready transcript. The host uses the hash computed locally for this connection. The encrypted payload carries canonical Base64 of the 91-byte DER SubjectPublicKeyInfo (`id-ecPublicKey`, named curve `prime256v1`, uncompressed point) and the strict DER ECDSA signature (one sequence of minimally encoded positive, in-range integers `r` and `s`). The phone normalizes to low-S using a vetted library. Reject high-S, non-canonical encodings and trailing bytes. No proof algorithm negotiation or fallback.

Pairing requires a two-step connection-key attestation exchange on the encrypted channel after invite admission. This pairing step is not an additional RPC allowed before activation. The phone sends the connection-key exchange before approval-key registration, but the host accepts either order. Terminal confirmation requires both a bound attested connection key and a registered attested approval key. Provisional sending order within the connection-key exchange:

1. The phone requests a connection-key challenge (no key fields); the host returns a fresh 32-byte challenge bound to the pairing transcript and channel. The connection challenge is separate from the approval challenge, single-use, and has the same expiry window.
2. The phone generates the key using that challenge and submits the canonical P-256 DER SPKI, DER transcript signature, and DER attestation chain (leaf first). The host binds the key only after verifying the proof, byte-for-byte SPKI equality, the chain and fresh revocation status, and the connection-key policy (hardware-generated P-256 SIGN, verified and locked boot, configured app identity, and no user-authentication or unlock requirement). Any refusal is `unauthorized` and binds no key.

Reconnects prove possession of the stored key without repeating attestation. The connection key can sign while the phone is locked; the separate approval key still requires per-use authentication.

*Superseded by Amendment 1: Orca's Ed25519 proof previously authenticated the separate connection key, not approvals.*

## Signed requests and permission responses

The signed fields of `permission.respond` are the single source of truth for the approval signature context (SECURITY.md and ADR-0010 refer here). They are: host identity key fingerprint, session ID, session epoch, request ID, host-issued nonce, request digest, decision, expiry timestamp and idempotency key. The signature is made by the device approval key (user-authentication-bound, registered at pairing): **ECDSA P-256 over SHA-256, DER-encoded signature, SPKI public key** (EPIC-0B spike 5). The signed bytes start with a domain-separation tag naming the method (the spike used `gentle-remote/v1/permission.respond|...`; the canonical encoding is fixed in EPIC-5). Request IDs are unique per (session, epoch).

`session.prompt`, `session.steer` and `session.abort` are signed by the same device key with the same user authentication, so a stolen unlocked phone or a modified client cannot drive the agent. Their signed fields are the `permission.respond` fields minus the decision and the request digest, plus a digest of the command payload.

The bridge extension is authoritative for permission responses: it verifies the signature against the paired devices' approval public keys, the request digest, the expiry and nonce, and performs atomic one-time resolution, returning a conflict if the request was already resolved (in the terminal or by another device). It trusts no local peer. EPIC-1 M2 owns per-load verification of the full signed registry and device list in the bridge. ADR-0017 removes the Keychain anchor; the separate host checks are startup integrity and per-connection verification against a trusted phone pin. The host daemon only pre-filters (signature, digest, expiry) to reject obviously bad requests early; its check never replaces the extension's. Remote responses cannot create persistent rules.

## Local host–bridge channel
The local host–bridge channel uses the implemented, mandatory [ADR-0018 shared-secret handshake](adr/0018-local-channel-handshake.md) on native macOS, Linux and Windows: both ends prove knowledge of a fresh per-session secret before the bridge hello. macOS and Linux use per-session Unix sockets with directory/socket ownership and mode checks (0700/0600) and retain the OS peer-UID check. The Windows named-pipe transport (W4/W5) is planned and not yet built. Once built, it will stay off by default until the W8 run on real Windows hardware passes, verifying remote-client rejection and user-only secret-file access. The planned transport has no OS peer-identity check: any local user could attempt to connect to the pipe, and a same-user process could read the secret and impersonate a local peer. The handshake grants no application authorization.

## Provisional pairing envelope (T6)

The pairing link is `gentle-remote://pair?code=<Orca v2 offer code>` ([ADR-0023](adr/0023-gentle-remote-pairing-scheme.md)); the offer payload is Orca's, unchanged, and parsers also accept legacy `orca://pair?code=` and a raw code.

This envelope is only for the outbound pairing attempt; it is **not** the final EPIC-5 schema. The preserved first data frame is the Orca E2EE v2 hello; the host replies with the v2 ready text frame. Subsequent messages are E2EE v2 binary frames, with incoming sealed frames capped at 256 KiB. The invite deadline bounds admission and attestation. The first sealed payload is the app invite token as UTF-8, not the relay routing credential. Spending it binds the pending device to the E2EE transcript. The host replies with `{"result":{"status":"admitted"}}` or closes on invalid admission.

Send one UTF-8 JSON request at a time: `{"method":"…","params":{…}}`. The reply is `{"result":…}` or `{"error":"unauthorized"}` for refused calls. Pending `host.info` ignores its parameters and returns `versions`, `features`, and only the approved registry `head` (`counter` and lowercase hex `digest`), never any records. No session method is reachable.

`device.registerApprovalKey` carries two distinct exchanges via `params.op`:

| Operation | Other parameters | Result |
|---|---|---|
| `connection_challenge` | none | `challenge` |
| `bind_connection` | `spki_der`, `proof_der`, `chain_der` | `status: connection_bound` |
| `challenge` | none; only after connection binding | `challenge` |
| `register` | `algorithm: ecdsa-p256`, `spki_der`, `chain_der`, `label` | `status: pending`, `fingerprint` |

Challenges and DER fields use padded standard Base64, with `chain_der` an array of certificates, leaf first. Challenges are separate, single-use and expire after two minutes. The transcript proof uses the attested connection key; approval-key registration uses its own attestation policy. After `pending`, the phone waits without sending further application frames. The host requires explicit local confirmation of the sanitized label, approval-key fingerprint and verified security level, then a local passphrase to sign a single registry change with an empty workspace allowlist.

The **commit boundary** is the host event loop authorizing the writer to stage the signed registry candidate. This happens after both prompts and signing; the loop polls relay control and the peer first. Cancellation or transport loss observed before authorization prevents any registry install. After authorization, the writer completes its atomic install attempt (including the final conflict check), even if the phone disconnects or the operator presses Ctrl-C. The host reloads and verifies the registry before sending the final sealed result `{"result":{"status":"activated","head":{"counter":N,"digest":"<64-lowercase-hex>"}}}` and closes the splice. A refusal closes without an activation result. A missing result does not prove that trust was not written; on a directory sync error or uncertain delivery, check the registry before retrying. The provisional result is not a replacement for EPIC-5 pin verification and storage. See the [operator runbook](runbooks/pair.md).

## Provisional reconnect envelope (T38)

This is the wire of `gentle-remote serve` for a paired phone that reconnects; like the pairing envelope above it is **provisional** and EPIC-5 owns the final schema. The phone dials the relay as for pairing and runs the E2EE v2 handshake; there is no invite. The first sealed frame is the connection-device proof from [Connection-device proof](#connection-device-proof), as UTF-8 JSON: `{"proof":{"spki_der":"<Base64>","proof_der":"<Base64>"}}` (padded standard Base64, no other fields). The host verifies it against its own transcript hash through the revocation gate. On success it replies `{"result":{"status":"authenticated"}}`. Every refusal (malformed frame, bad proof, unknown, pending or revoked device) gets the same sealed `{"error":"unauthorized"}` and a close; the host does not say which case applied, and a pending device is simply not in the registry.

After that the connection is served as `{"method":"…","params":{…}}` requests with `{"result":…}` or `{"error":…}` replies. Only `host.info` is served; every other method returns `unauthorized`. `host.info` returns `versions` (`["serve-provisional-1"]`), `features` (empty) and `head` (`counter`, lowercase hex `digest`), and with `include_head: true` also `head_record`, the 233-byte canonical head record as padded standard Base64. `since_counter` and `include_pinned` return `{"error":"invalid"}` until the phone-pin exchange exists. A malformed request returns `invalid`. At most four connections are served at once; the handshake, proof and `authenticated` reply must finish within 10 s of the host receiving the hello and an idle connection is closed after 5 minutes. A device that reconnects replaces its older connection, which is closed. The host re-reads the registry when it changes (and retries after a failed read) and closes the live connections of any device that is no longer in it; after the reload returns no frame is queued for a removed device (a device removed before its `authenticated` reply is queued is never sent it); one frame queued before the reload may still be transmitted. An unauthenticated peer that knows the relay host ID can hold a connection slot for the 10 s deadline, and the relay hides the peer's source, so there is no per-source limit.

## Approval-key registration
The phone sends approval-key registration at the application layer over the established E2EE v2 channel after it sends the connection-key exchange described above (the Orca pairing wire is unchanged). Fields: algorithm `ecdsa-p256`, SPKI public key, **Android key attestation certificate chain (required)**, label; exact method name and schema are fixed in EPIC-5. The host advertises the capability in `host.info`; until local terminal confirmation the device is pending and only `host.info` and registration are accepted (pre-activation allowlist above).

The attestation challenge is **host-issued**: the registration method is a two-step exchange within the one method. A first call without a key returns a single-use, short-lived challenge bound to the device and the E2EE channel; the second call carries the key and the chain, which must attest exactly that challenge. The host verifies, and fails closed (typed `unauthorized`, nothing stored) unless all hold:
- the full chain validates to pinned Google attestation roots, and no certificate is revoked per Google's attestation revocation status list;
- the attested challenge equals the host-issued challenge, unused and unexpired;
- `attestationSecurityLevel` and `keymasterSecurityLevel` are both TrustedEnvironment or StrongBox (software is rejected);
- the authorization list shows user authentication required with per-use authentication (timeout 0), purpose SIGN only, algorithm EC, curve P-256, and the attested public key equals the SPKI public key being registered;
- the attested application id and signing certificate digest are those of Gentle Mobile.

The terminal confirmation shows the key fingerprint **and** the attested security level (TEE or StrongBox).

## Registry head and phone pin
The host's approved-device registry is a hash-chained list of records signed by a P-256 registry key unlocked by passphrase at the local terminal ([ADR-0017](adr/0017-platform-agnostic-host-signing-key.md)). `host.info` returns the **head record digest** (SHA-256 of the full canonical head record: its 233 bytes including the signature, layout in [ADR-0016](adr/0016-epic-3-registry-and-attestation.md)) and the **counter** of that head. Pinning only the key is not enough (splice forgery, spike review R1-001); the digest covers the whole chain through each record's `prev` field.

**Terminology (defined once; other documents link here).**
- **Terminal fingerprint**: the value the host prints in the terminal after each registry change: the head digest and counter.
- **Registry key fingerprint**: the fingerprint of the signing public key printed by the host startup check; it is not the head digest used to confirm a phone pin and can stay the same across a rollback.
- **Operator's kept fingerprint**: the copy of the terminal fingerprint that the operator keeps and compares out of band. It is updated only by the operator reading the terminal.
- **Phone pin**: the head digest, the counter and the pinned record's registry public key (this is the one stored shape; the phone does not keep the full record), stored on the paired phone. It is set once at pairing and afterwards advanced automatically, and only when the host proves the new head extends the pinned one (below). It is never re-set by the operator: the only way to replace a pin is to remove the host on the phone and pair again.

**`since_counter` semantics (defined once; other documents link here).**
- **Bound**: exclusive. The host returns the records whose counter is greater than `since_counter`.
- **Pinned record**: the record whose counter equals `since_counter` is never part of the returned records. The host cannot tell a first page from a later page by `since_counter` alone, so the request carries an explicit flag: `include_pinned: true`, which the phone sets only on the first page of an extension check (`since_counter` equal to its pinned counter). `include_pinned` is an optional request parameter: when set, it asks the host for that record in a separate optional field, `pinned_record`. `pinned_record` is present if and only if the device is activated, `include_pinned` is set and `since_counter` names a record; otherwise it is absent. Without `since_counter`, `include_pinned` is ignored: there is no counter to name a record, so no `pinned_record`. If `since_counter` names no record (a counter above the head counter or one the registry does not contain), the call fails with the `invalid` error and returns no records, no `pinned_record` and no `head_record` (see [Errors](#errors)). This error applies only after activation, and the phone refuses (see Refusal). Later pages (`since_counter` is the last verified counter) do not set the flag, so `pinned_record` is absent. When `pinned_record` is present, the phone checks that its SHA-256 equals the pinned digest. On later pages the phone verifies continuity instead: each returned record's `prev` digest must equal the digest of the record the phone last verified (for the first record of a page, the last record of the previous page).
- **Head record field**: `head_record` in the `host.info` result is the full canonical head record. `include_head` is an optional request parameter that asks for it. `head_record` is present if and only if the device is activated, `include_head` is set and any `since_counter` given names a record (`since_counter` is not required). The phone sends it only in the post-activation pairing call (the `host.info` call it makes after activation to pin the head). If the same request also names an unknown `since_counter`, the call fails with the error above. The per-connection extension check never sets it (it uses `pinned_record` and the returned records). The phone uses it only to take the registry public key at pairing (the Pin at pairing bullet under Phone behaviour in [this section](#registry-head-and-phone-pin)).
- **Paging cursor**: the last record counter verified by the phone. When the gap exceeds the maximum records per response, the phone repeats the call with `since_counter` set to that counter.

Phone behaviour (wire fields and durable pin storage in EPIC-5; the method is `host.info` with `since_counter`):
- **Pin at pairing.** The phone pins the head AFTER its own pairing record is appended: the host appends the record that adds the phone only on terminal confirmation (with the local passphrase), and the terminal then prints the terminal fingerprint of that new head. The phone calls `host.info` after activation with `include_head: true`, shows the head it received, and pins it only when the operator confirms the head equals the terminal fingerprint. At pairing the phone receives the full canonical head record in the `head_record` field of the `host.info` result (defined above) and accepts the record's registry public key only if the SHA-256 of that record equals the head digest the operator confirmed against the terminal fingerprint; the pin is the digest, the counter and that key. The pin therefore always covers a registry that already contains the phone.
- **Check on every connection**, before any request other than `host.info` and before any signed message is sent. The phone calls `host.info` with `since_counter` set to its pinned counter and `include_pinned: true` (first page only; the bound, the flag, the pinned record and paging are defined once in the [`since_counter` semantics](#registry-head-and-phone-pin) block above). The head is accepted if it equals the pin, or if the registry extends the pin: the returned records (counter greater than `since_counter`, exclusive) are each chained by `prev` from the pinned record and signed by the key current before it (a rotation by the old key); the first returned record is checked against the pinned record's registry public key held in the pin, so the phone never has to trust a key the host supplies. If the gap exceeds the maximum records per response, the phone pages as defined there and accepts only when the final head extends the pin. On acceptance the phone advances its phone pin (digest, counter and the current registry public key) automatically (the head digest changes on every registry change, so a legitimate pairing or revocation moves it); the terminal fingerprint moves in step, and the operator updates the operator's kept fingerprint from the terminal, not from the phone.
- **Refusal.** If the head does not extend the pin (digest mismatch at the pinned counter, lower counter, broken chain or bad signature) or the host answers an unknown `since_counter` with the `invalid` error, the phone refuses the host: it closes the session, sends nothing signed, and shows "This host's device registry changed unexpectedly and does not match what this phone pinned. It may have been reset or tampered with. Do not approve anything. Compare the registry head (counter and digest) printed in the host terminal with the head you kept. The startup signing-key fingerprint alone does not detect a rollback. Remove this host and pair again only after you have verified the registry head." The refusal is detection and alert only: it protects this phone and tells the user, but it does not revoke anything on the host or end a forged-approval window, which lasts until the operator re-establishes the registry. The phone never retries or continues after a refusal. No automatic re-pin after a refusal, and replacing the pin needs a fresh terminal-confirmed pairing. The refusal is a client-side decision with no host error code of its own. The host's reply that triggers it is either a normal `host.info` result (the pin mismatches above) or the `invalid` error (an unknown `since_counter`).
- A host that wiped its state fails closed with every device unpaired (registry missing or mismatched), so a returning phone cannot connect until re-paired; a wipe followed by a rogue re-setup is caught here, because the new chain does not contain the pinned record.

The host-side fresh pin check rejects an ahead or non-extending phone pin. There is no local OS anchor; across restarts rollback detection depends on a trusted phone connecting. The running revocation gate retains its last verified head only in process. See [ADR-0020](adr/0020-device-authentication-and-revocation.md) for the connection-proof/reload contract and [ADR-0019](adr/0019-host-identity-key-storage-and-rotation.md) for the signed host-identity handover (wire integration not shipped).

## Errors
Typed error taxonomy (finalized in EPIC-5): `unauthorized` (including a missing or invalid signature), `revoked`, `not_found`, `conflict` (already resolved, stale revision, or reason `expired` for an expired request or nonce), `invalid` (schema/size, request digest mismatch), `rate_limited`, `unavailable` (host shutting down or terminal closed), `version_unsupported`.

## State synchronization
Snapshot at revision N followed by ordered deltas N+1. Subscribe with last revision and session epoch; replay bounded history or send fresh snapshot. The bridge extension produces the revisions and the session epoch. The epoch changes when the Gentle Shell process restarts or whenever the extension cannot guarantee delta continuity. Atomic snapshot/subscription boundary; detect gaps, duplicates and epoch changes. No raw Pi event mapping is duplicated on mobile. Serialize only explicit remote DTOs; exclude secrets.
```mermaid
sequenceDiagram
 participant M as Mobile
 participant R as Relay
 participant H as Rust host
 participant S as Gentle Shell session
 M->>R: Encrypted subscribe
 R->>H: Forward frame
 H->>S: Authorized subscription via bridge extension
 S-->>M: Snapshot revision N via host and relay
 M->>H: Prompt via relay
 H->>S: Validated command
 S-->>M: Ordered deltas via host and relay
 Note over M,S: Disconnect does not stop session
 M->>H: Reconnect and last revision
 H-->>M: Replay or fresh snapshot
```
Pairing: single-use expiring invite, authenticated host identity, explicit host confirmation, secure storage and host-enforced revocation. Exact wire fields and cryptography remain EPIC-0A/0B deliverables.
