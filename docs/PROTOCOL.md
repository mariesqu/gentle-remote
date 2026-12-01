# Protocol design
Three independent layers: Orca relay wire contract; Orca-compatible authenticated encrypted channel (E2EE v2 only); Gentle application API. First two must match pinned upstream, not an invented protocol. Application DTOs generated from Rust with schema and TS drift checks. Version negotiation and feature discovery (`host.info`); typed errors and request IDs. Validate size, schema and authorization before dispatch. Idempotency scoped to device/session; never blindly replay mutations after disconnect.

## v1 methods and authorization
v1 has a single capability, `session.operate`, granted to a paired device for its allowlisted workspaces. Every method checks pairing state and revocation before dispatch; every method except `host.info` also checks the workspace allowlist. `host.info` needs a paired device but no allowlist check because it names no workspace.

| Method | v1 | Mutating | Idempotency key | Signed (device key) | Authorization |
|---|---|---|---|---|---|
| `host.info` (version, feature discovery) | yes | no | no | no | paired, not revoked |
| `session.list` | yes | no | no | no | paired, not revoked; allowlisted workspaces only |
| `session.subscribe` / `unsubscribe` | yes | no | no | no | paired, not revoked; workspace allowlisted |
| `session.history` (paginated) | yes | no | no | no | paired, not revoked; workspace allowlisted |
| `session.prompt` | yes | yes | required | yes | paired, not revoked; workspace allowlisted; valid device signature |
| `session.steer` | yes | yes | required | yes | paired, not revoked; workspace allowlisted; valid device signature |
| `session.abort` | yes | yes | required | yes | paired, not revoked; workspace allowlisted; valid device signature |
| `permission.respond` | yes | yes | required; bound to request digest | yes | paired, not revoked; workspace allowlisted; valid device signature over the request digest |

`host.info` reports supported protocol versions and optional features (feature discovery). It is not a permission check; the only authorization capability is `session.operate`.

Post-v1: `session.create`, `agent.list/stop`, `git.diff`, `model.list/set`, `task.list`, plus a role matrix if roles are introduced.

## Limits and chunking
The pinned Orca transport limits payloads to 1 MiB (confirm in EPIC-0B). Snapshots, history and long tool output are paginated or chunked under that limit; no single DTO may assume it fits. Concrete bounds (replay buffer length, idempotency key lifetime, max subscriptions per device, request rate, approval expiry window, nonce lifetime) are fixed in EPIC-5 and recorded here.

## Signed requests and permission responses
The signed fields of `permission.respond` are the single source of truth for the approval signature context (SECURITY.md and ADR-0010 refer here). They are: host identity key fingerprint, session ID, session epoch, request ID, host-issued nonce, request digest, decision, expiry timestamp and idempotency key. The signature is made by the device approval key (user-authentication-bound, registered at pairing). Request IDs are unique per (session, epoch).

`session.prompt`, `session.steer` and `session.abort` are signed by the same device key with the same user authentication, so a stolen unlocked phone or a modified client cannot drive the agent. Their signed fields are the `permission.respond` fields minus the decision and the request digest, plus a digest of the command payload.

The bridge extension is authoritative for permission responses: it verifies the signature against the paired devices' approval public keys, the request digest, the expiry and nonce, and performs atomic one-time resolution, returning a conflict if the request was already resolved (in the terminal or by another device). It trusts no local peer. The host daemon only pre-filters (signature, digest, expiry) to reject obviously bad requests early; its check never replaces the extension's. Remote responses cannot create persistent rules.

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
