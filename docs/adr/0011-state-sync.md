# ADR-0011: Revision synchronization
Status: Proposed baseline; validate during audit.

Decision and rationale: Snapshot plus ordered deltas and resync. State is produced by the `gentle-remote-bridge` extension with per-session revisions and an epoch (ADR-0015). The epoch changes when the Gentle Shell process restarts or continuity cannot be guaranteed; clients then receive a fresh snapshot.

Consequences: document implementation evidence and tests; changes require owner review and superseding ADR.
