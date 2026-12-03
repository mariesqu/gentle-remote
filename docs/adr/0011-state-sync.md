# ADR-0011: Revision synchronization
Status: Accepted 2026-12-03; EPIC-0B spike 4 GO ([evidence](../../spikes/04-bridge/RESULT.md), [Rust client](../../spikes/04-bridge/rust-client/RESULT.md)).

Decision and rationale: Snapshot plus ordered deltas and resync. State is produced by the `gentle-remote-bridge` extension with per-session revisions and an epoch (ADR-0015). The epoch changes when the Gentle Shell process restarts or whenever the extension cannot guarantee delta continuity; clients then receive a fresh snapshot.

Spike evidence: the bridge issues a random epoch per instance and an incrementing `rev` per event; commands carrying a stale epoch are refused; a Rust client detected gaps, duplicates and epoch changes, replayed with `replay{after}` and rebuilt from `hello` when the replay ring (256 events) no longer held the range. The bridge closes on `session_shutdown` and reopens on `session_start` with a new epoch, because the old extension instance's `sendUserMessage` and `abort` throw after `/new`, session switch and reload. Production adds `oldest_rev` in `hello` (so a client can resync without a round trip), a ring bounded by bytes and a persisted per-device command counter.

Consequences: document implementation evidence and tests; changes require owner review and superseding ADR.
