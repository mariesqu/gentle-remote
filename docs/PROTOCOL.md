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

`host.info` reports supported protocol versions and optional features (feature discovery) and the approved-device registry head: head record digest and counter. With the optional `since_counter` parameter it also returns the registry records with a counter greater than `since_counter` (the bound is exclusive), which is how a phone requests the records after its pin; there is no separate registry method ([Registry head and phone pin](#registry-head-and-phone-pin)). **Before activation `since_counter`, `include_pinned` and `include_head` are not honoured:** a pending device (paired, not yet activated) gets the head only and no records, no `pinned_record` and no `head_record`, whatever values it sends. A phone pins only after its own pairing record is appended and the device is activated, so it never needs records earlier. After activation the host returns at most the maximum records per response ([Limits and chunking](#limits-and-chunking)); a longer gap is paged by repeating the call with `since_counter` set to the last record counter verified by the phone ([`since_counter` semantics](#registry-head-and-phone-pin)). It is not a permission check; the only authorization capability is `session.operate`.

Post-v1: `session.create`, `agent.list/stop`, `git.diff`, `model.list/set`, `task.list`, plus a role matrix if roles are introduced.

## Limits and chunking
EPIC-0B spike 6 measured the bounds ([evidence](../spikes/01-relay-identity/RESULT.md)): the relay's 8 MiB frame limit bounds application payloads on the spliced data path (8 MiB passes, 8 MiB + 1 B closes the whole splice with 4408); the 1 MiB limit applies only to the host control socket. Design target is far below the ceiling: a snapshot is one frame (at most about 0.9 MiB with every cap saturated) and `session.history` is paginated at most 1 MiB per frame (a 500-message transcript can exceed 8 MiB). The host never sends an oversize frame. No single DTO may assume it fits. Concrete bounds (replay buffer length, idempotency key lifetime, max subscriptions per device, request rate, approval expiry window, nonce lifetime, maximum records per `host.info` response with pagination via `since_counter`) are fixed in EPIC-5 and recorded here.

## Signed requests and permission responses
The signed fields of `permission.respond` are the single source of truth for the approval signature context (SECURITY.md and ADR-0010 refer here). They are: host identity key fingerprint, session ID, session epoch, request ID, host-issued nonce, request digest, decision, expiry timestamp and idempotency key. The signature is made by the device approval key (user-authentication-bound, registered at pairing): **ECDSA P-256 over SHA-256, DER-encoded signature, SPKI public key** (EPIC-0B spike 5; Orca's Ed25519 device-proof is not used because Ed25519 is software-only in the Android Keystore on the test device). The signed bytes start with a domain-separation tag naming the method (the spike used `gentle-remote/v1/permission.respond|...`; the canonical encoding is fixed in EPIC-5). Request IDs are unique per (session, epoch).

`session.prompt`, `session.steer` and `session.abort` are signed by the same device key with the same user authentication, so a stolen unlocked phone or a modified client cannot drive the agent. Their signed fields are the `permission.respond` fields minus the decision and the request digest, plus a digest of the command payload.

The bridge extension is authoritative for permission responses: it verifies the signature against the paired devices' approval public keys, the request digest, the expiry and nonce, and performs atomic one-time resolution, returning a conflict if the request was already resolved (in the terminal or by another device). It trusts no local peer. Not built yet (to be built in EPIC-1 M2 on the EPIC-3 verifier library; anchor access per the EPIC-3 decision): every time it loads approval keys it verifies the full registry chain and the anchored head digest itself (not only the host at start), so an edit that leaves the anchor intact, such as an edit made after start, is refused. How the extension acquires the anchor, and what the per-load check does not cover, is in [ADR-0010](adr/0010-authorization.md#anchor-acquisition-by-the-extension). The host daemon only pre-filters (signature, digest, expiry) to reject obviously bad requests early; its check never replaces the extension's. Remote responses cannot create persistent rules.

## Approval-key registration
The approval public key is registered at the application layer as the first message over the established E2EE v2 channel (the Orca pairing wire is unchanged). Fields: algorithm `ecdsa-p256`, SPKI public key, **Android key attestation certificate chain (required)**, label; exact method name and schema are fixed in EPIC-5. The host advertises the capability in `host.info`; until local terminal confirmation the device is pending and only `host.info` and registration are accepted (pre-activation allowlist above).

The attestation challenge is **host-issued**: the registration method is a two-step exchange within the one method. A first call without a key returns a single-use, short-lived challenge bound to the device and the E2EE channel; the second call carries the key and the chain, which must attest exactly that challenge. The host verifies, and fails closed (typed `unauthorized`, nothing stored) unless all hold:
- the full chain validates to pinned Google attestation roots, and no certificate is revoked per Google's attestation revocation status list;
- the attested challenge equals the host-issued challenge, unused and unexpired;
- `attestationSecurityLevel` and `keymasterSecurityLevel` are both TrustedEnvironment or StrongBox (software is rejected);
- the authorization list shows user authentication required with per-use authentication (timeout 0), purpose SIGN only, algorithm EC, curve P-256, and the attested public key equals the SPKI public key being registered;
- the attested application id and signing certificate digest are those of Gentle Mobile.

The terminal confirmation shows the key fingerprint **and** the attested security level (TEE or StrongBox).

## Registry head and phone pin
The host's approved-device registry is a hash-chained list of records signed by a Secure Enclave key with user presence ([ADR-0010](adr/0010-authorization.md)). `host.info` returns the **head record digest** (SHA-256 of the full canonical head record) and the **counter** of that head. Pinning only the key is not enough (splice forgery, spike review R1-001); the digest covers the whole chain through each record's `prev` field.

**Terminology (defined once; other documents link here).**
- **Terminal fingerprint**: the value the host prints in the terminal after each registry change: the head digest and counter.
- **Operator's kept fingerprint**: the copy of the terminal fingerprint that the operator keeps and compares out of band. It is updated only by the operator reading the terminal.
- **Phone pin**: the head digest, the counter and the pinned record's SE public key (this is the one stored shape; the phone does not keep the full record), stored on the paired phone. It is set once at pairing and afterwards advanced automatically, and only when the host proves the new head extends the pinned one (below). It is never re-set by the operator: the only way to replace a pin is to remove the host on the phone and pair again.

**`since_counter` semantics (defined once; other documents link here).**
- **Bound**: exclusive. The host returns the records whose counter is greater than `since_counter`.
- **Pinned record**: the record whose counter equals `since_counter` is never part of the returned records. The host cannot tell a first page from a later page by `since_counter` alone, so the request carries an explicit flag: `include_pinned: true`, which the phone sets only on the first page of an extension check (`since_counter` equal to its pinned counter). The host returns the record in a separate optional field, `pinned_record`, exactly when `include_pinned` is set, and never otherwise. Later pages (`since_counter` is the last verified counter) do not set the flag, so `pinned_record` is absent. Before activation the flag is ignored, like `since_counter`. When `pinned_record` is present, the phone checks that its SHA-256 equals the pinned digest. On later pages the phone verifies continuity instead: each returned record's `prev` digest must equal the digest of the record the phone last verified (for the first record of a page, the last record of the previous page).
- **Head record field**: `head_record` in the `host.info` result is the full canonical head record. The host returns it exactly when the request sets `include_head: true`, which the phone sends only in the post-activation pairing call (the `host.info` call it makes after activation to pin the head); before activation the flag is ignored. The per-connection extension check never sets it (it uses `pinned_record` and the returned records). The phone uses it only to take the SE public key at pairing (the Pin at pairing bullet under Phone behaviour in [this section](#registry-head-and-phone-pin)).
- **Paging cursor**: the last record counter verified by the phone. When the gap exceeds the maximum records per response, the phone repeats the call with `since_counter` set to that counter.

Phone behaviour (exact fields fixed in EPIC-5; the method is `host.info` with `since_counter`):
- **Pin at pairing.** The phone pins the head AFTER its own pairing record is appended: the host appends the record that adds the phone only on terminal confirmation (with presence), and the terminal then prints the terminal fingerprint of that new head. The phone calls `host.info` after activation with `include_head: true`, shows the head it received, and pins it only when the operator confirms the head equals the terminal fingerprint. At pairing the phone receives the full canonical head record in the `head_record` field of the `host.info` result (defined above) and accepts the record's SE public key only if the SHA-256 of that record equals the head digest the operator confirmed against the terminal fingerprint; the pin is the digest, the counter and that key. The pin therefore always covers a registry that already contains the phone.
- **Check on every connection**, before any request other than `host.info` and before any signed message is sent. The phone calls `host.info` with `since_counter` set to its pinned counter and `include_pinned: true` (first page only; the bound, the flag, the pinned record and paging are defined once in the [`since_counter` semantics](#registry-head-and-phone-pin) block above). The head is accepted if it equals the pin, or if the registry extends the pin: the returned records (counter greater than `since_counter`, exclusive) are each chained by `prev` from the pinned record and signed by the key current before it (a rotation by the old key); the first returned record is checked against the pinned record's SE public key held in the pin, so the phone never has to trust a key the host supplies. If the gap exceeds the maximum records per response, the phone pages as defined there and accepts only when the final head extends the pin. On acceptance the phone advances its phone pin (digest, counter and the current SE public key) automatically (the head digest changes on every registry change, so a legitimate pairing or revocation moves it); the terminal fingerprint moves in step, and the operator updates the operator's kept fingerprint from the terminal, not from the phone.
- **Refusal.** If the head does not extend the pin (digest mismatch at the pinned counter, lower counter, broken chain or bad signature), the phone refuses the host: it closes the session, sends nothing signed, and shows "This host's device registry changed unexpectedly and does not match what this phone pinned. It may have been reset or tampered with. Do not approve anything. Check the fingerprint printed in the host terminal; if you trust it, remove this host and pair again." The refusal is detection and alert only: it protects this phone and tells the user, but it does not revoke anything on the host or end a forged-approval window, which lasts until the operator re-establishes the registry. No automatic re-pin after a refusal, and replacing the pin needs a fresh terminal-confirmed pairing. This is a client-side check, so there is no host error code; the host answers `host.info` as usual.
- A host that wiped its state fails closed with every device unpaired (registry missing or mismatched), so a returning phone cannot connect until re-paired; a wipe followed by a rogue re-setup is caught here, because the new chain does not contain the pinned record.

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
