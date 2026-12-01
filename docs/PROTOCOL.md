# Protocol design
Three independent layers: Orca relay wire contract; Orca-compatible authenticated encrypted channel; Gentle application API. First two must match pinned upstream, not an invented protocol. Application DTOs generated from Rust with schema and TS drift checks. Proposed methods: session.list/create/history/prompt/steer/abort/subscribe, permission.respond, agent.list/stop, git.diff, model.list/set, task.list. Version negotiation and capability discovery; typed errors and request IDs. Validate size, schema and authorization before dispatch. Idempotency scoped to device/session; never blindly replay mutations after disconnect.
## State synchronization
Snapshot at revision N followed by ordered deltas N+1. Subscribe with last revision and session epoch; replay bounded history or send fresh snapshot. Atomic snapshot/subscription boundary; detect gaps, duplicates and epoch changes. No raw Pi event mapping duplicated on mobile. Serialize only explicit remote DTOs; exclude secrets.
```mermaid
sequenceDiagram
 participant M as Mobile
 participant R as Relay
 participant H as Rust host
 participant S as Session actor
 M->>R: Encrypted subscribe
 R->>H: Forward frame
 H->>S: Authorized subscription
 S-->>M: Snapshot revision N via host and relay
 M->>H: Prompt via relay
 H->>S: Validated command
 S-->>M: Ordered deltas via host and relay
 Note over M,S: Disconnect does not stop session
 M->>H: Reconnect and last revision
 H-->>M: Replay or fresh snapshot
```
Pairing: single-use expiring invite, authenticated host identity, explicit host confirmation, secure storage and revocation. Exact wire fields and cryptography remain Phase 0 deliverables.