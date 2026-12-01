# ADR-0011: Revision synchronization
Status: Proposed baseline; to be validated by EPIC-0B spike 4.

Decision and rationale: Snapshot plus ordered deltas and resync. State is produced by the `gentle-remote-bridge` extension with per-session revisions and an epoch (ADR-0015). The epoch changes when the Gentle Shell process restarts or whenever the extension cannot guarantee delta continuity; clients then receive a fresh snapshot.

Consequences: document implementation evidence and tests; changes require owner review and superseding ADR.
