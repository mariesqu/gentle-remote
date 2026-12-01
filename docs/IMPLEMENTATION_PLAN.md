# Implementation plan
## EPIC-00 — Upstream source and protocol audit
Estimate: 3 days. Dependency: none. Phase 4 also requires Phase 2 and 3.

Deliverables: Pin commits, trace source and licenses, map dependencies and crypto/wire contracts, document blockers.

Acceptance: Every integration point has source evidence and a reuse/port strategy.

Definition of done: tests, documentation, review, no unresolved critical security issues.

## EPIC-01 — Native Rust relay transport
Estimate: 7 days. Dependency: EPIC-00. Phase 4 also requires Phase 2 and 3.

Deliverables: Implement registration, director/cell connection, framing, heartbeat, cancellation and backoff.

Acceptance: Rust host exchanges compatible frames with unmodified self-hosted Orca relay.

Definition of done: tests, documentation, review, no unresolved critical security issues.

## EPIC-02 — Cryptography and device pairing
Estimate: 7 days. Dependency: EPIC-01. Phase 4 also requires Phase 2 and 3.

Deliverables: Port exact audited handshake, pairing, secure storage, revocation and test vectors.

Acceptance: Existing mobile transport establishes mutually authenticated encrypted channel.

Definition of done: tests, documentation, review, no unresolved critical security issues.

## EPIC-03 — Shared Gentle runtime
Estimate: 8 days. Dependency: Phase 0; may parallel transport work. Phase 4 also requires Phase 2 and 3.

Deliverables: Extract session ownership, actor dispatcher, event broadcast, permissions and snapshots.

Acceptance: Desktop regression passes; two clients observe/control one session.

Definition of done: tests, documentation, review, no unresolved critical security issues.

## EPIC-04 — Remote protocol and API
Estimate: 5 days. Dependency: EPIC-03. Phase 4 also requires Phase 2 and 3.

Deliverables: Versioned DTOs, generated TS, authorization, subscriptions and idempotency.

Acceptance: Remote client discovers sessions, prompts, streams and resolves permissions.

Definition of done: tests, documentation, review, no unresolved critical security issues.

## EPIC-05 — Native GPUI integration
Estimate: 4 days. Dependency: EPIC-04. Phase 4 also requires Phase 2 and 3.

Deliverables: Remote settings, relay configuration, pairing and revocation.

Acceptance: All remote setup available natively in GPUI.

Definition of done: tests, documentation, review, no unresolved critical security issues.

## EPIC-06 — Gentle Mobile companion
Estimate: 10 days. Dependency: EPIC-05. Phase 4 also requires Phase 2 and 3.

Deliverables: Adapt Orca Expo transport and screens, sessions, chat, approvals and reconnect.

Acceptance: Continue same desktop session from Android/iOS over cellular.

Definition of done: tests, documentation, review, no unresolved critical security issues.

## EPIC-07 — Advanced capabilities
Estimate: 8 days. Dependency: EPIC-06. Phase 4 also requires Phase 2 and 3.

Deliverables: Agents, changes, Engram, profiles, GenUI, background jobs, notifications and multiple hosts.

Acceptance: Intended remote workflows work without desktop interaction.

Definition of done: tests, documentation, review, no unresolved critical security issues.

## EPIC-08 — Production hardening
Estimate: 8 days. Dependency: EPIC-07. Phase 4 also requires Phase 2 and 3.

Deliverables: Threat review, fuzzing, resilience, resource tests, release automation and compatibility.

Acceptance: Security and reliability gates pass.

Definition of done: tests, documentation, review, no unresolved critical security issues.
