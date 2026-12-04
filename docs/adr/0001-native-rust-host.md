# ADR-0001: Native Rust host
Status: Accepted constraint.

Decision and rationale: No Node sidecar; avoid planned rework.

Clarification (2026-12-01, ADR-0015): the `gentle-remote-bridge` extension runs inside the already-running Gentle Shell process and is loaded by it; it is not a separate sidecar process. The host daemon itself is native Rust.

Consequences: document implementation evidence and tests; changes require owner review and superseding ADR.
