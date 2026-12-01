# Protocol design
Three independent layers: Orca relay wire contract; Orca-compatible authenticated encrypted channel (E2EE v2 only); Gentle application API. First two must match pinned upstream, not an invented protocol. Application DTOs generated from Rust with schema and TS drift checks. Version negotiation and capability discovery; typed errors and request IDs. Validate size, schema and authorization before dispatch. Idempotency scoped to device/session; never blindly replay mutations after disconnect.

## v1 methods and authorization
v1 has a single capability, `session.operate`, granted to a paired device for its allowlisted workspaces. Every method checks pairing state, revocation and workspace allowlist before dispatch.

| Method | v1 | Mutating | Idempotency key |
|---|---|---|---|
| `host.info` (version, capabilities) | yes | no | no |
| `session.list` | yes | no | no |
| `session.subscribe` / `unsubscribe` | yes | no | no |
| `session.history` (paginated) | yes | no | no |
| `session.prompt` | yes | yes | required |
| `session.steer` | yes | yes | required |
| `session.abort` | yes | yes | required |
| `permission.respond` | yes | yes | required; bound to request digest |

Post-v1: `session.create`, `agent.list/stop`, `git.diff`, `model.list/set`, `task.list`, plus a role matrix if roles are introduced.

## Limits and chunking
The pinned Orca transport limits payloads to 1 MiB (confirm in EPIC-0B). Snapshots, history and long tool output are paginated or chunked under that limit; no single DTO may assume it fits. Concrete bounds (replay buffer length, idempotency key lifetime, max subscriptions per device, request rate) are fixed in EPIC-5 and recorded here.

## Permission responses
`permission.respond` carries the request ID, a digest of the request as displayed, the decision, an idempotency key and a signature over these fields by the device approval key (user-authentication-bound, registered at pairing). The host checks them before forwarding, and the bridge extension verifies them again itself before resolving any prompt (it trusts no local peer). Both reject missing or invalid signatures, mismatched digests, expired requests and requests already resolved (in the terminal or by another device). Remote responses cannot create persistent rules.

## Errors
Typed error taxonomy (finalized in EPIC-5): `unauthorized`, `revoked`, `not_found`, `conflict` (already resolved, stale revision), `invalid` (schema/size), `rate_limited`, `unavailable` (host shutting down or terminal closed), `version_unsupported`.

## State synchronization
Snapshot at revision N followed by ordered deltas N+1. Subscribe with last revision and session epoch; replay bounded history or send fresh snapshot. A session epoch changes whenever the runtime cannot guarantee delta continuity (Gentle Shell process restart). Atomic snapshot/subscription boundary; detect gaps, duplicates and epoch changes. The bridge extension produces revisions; no raw Pi event mapping is duplicated on mobile. Serialize only explicit remote DTOs; exclude secrets.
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
