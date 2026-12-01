# Implementation plan

Revised 2026-12-01 after an independent plan review. Scope is the lean v1 defined in [VISION.md](VISION.md#v1-scope); Android ships first. Estimates are ranges in developer-days and are re-baselined at the EPIC-0B go/no-go.

## Dependency graph

```mermaid
flowchart LR
 E0A[0A Paper audit] --> E0B[0B Feasibility spikes]
 E0B --> E1[1 Runtime extraction]
 E0B --> E2[2 Relay transport]
 E2 --> E3[3 E2EE v2 and pairing]
 E1 -->|M1 owner + subscribe| E4[4 Walking skeleton]
 E3 --> E4
 E4 --> E5[5 Protocol v1]
 E1 --> E5
 E5 --> E6[6 Android app v1]
 E5 --> E7[7 Desktop remote settings and lifecycle]
 E6 --> E8[8 Hardening and release]
 E7 --> E8
```

EPIC-1 runs in parallel with EPIC-2 and EPIC-3. With two engineers, the first real end-to-end slice (EPIC-4) lands around week 6.

## Common definition of done
Applies to every implementation epic (1–8). EPIC-0A and 0B have their own exit criteria.
- Exit criteria below are demonstrated by automated tests or a recorded, reproducible run.
- Docs, diagrams and affected ADRs updated in the same change.
- No open critical or high security finding in the epic's scope.
- No upstream change pushed without owner approval (see [UPSTREAM_STRATEGY.md](UPSTREAM_STRATEGY.md)).

## EPIC-0A — Paper audit (3d)
Depends on: none.

Deliverables:
- Complete the source traces still open in [UPSTREAM_AUDIT.md](UPSTREAM_AUDIT.md): director/control/attach/resume state machines, credential flows, E2EE v2 primitives and key schedule, GPUI state writers, mobile dependency graph.
- License and attribution decision for each upstream (Gentle Desktop has no root LICENSE; resolve before any vendoring).

Exit criteria: every integration point has pinned `file:line` evidence and a reuse, port or replace decision; unknowns are listed as 0B spike questions.

## EPIC-0B — Feasibility spikes and go/no-go (10d)
Depends on: 0A.

Spike code lives under `spikes/`, is excluded from production builds and is deleted or rewritten at exit. It is not production architecture.

Spikes and their go/no-go questions:
1. **Self-hosted relay identity.** Minimal ES256 issuer (keypair, static JWKS, token-minting CLI) plus the Orca relay in combined mode via docker-compose. Can a host register against an *unmodified* relay with our own issuer? If not, ADR-0002 falls back to a minimal patched relay fork.
2. **Rust registration.** A Rust client registers, receives a frame and heartbeats against the spike relay.
3. **E2EE v2 vectors.** Golden vectors for handshake, key schedule, counters and framing generated from the pinned TypeScript; a Rust prototype reproduces them byte for byte. Confirms v2-only is viable with the current mobile transport.
4. **GPUI extraction inventory.** Every state writer and event reducer in `crates/app/src/features/session` classified as move, adapt or stay; tokio vs GPUI executor bridging proven in a prototype.
5. **Mobile dependency map.** Which Orca mobile modules (transport, pairing journal, connection supervisor) build standalone in a fresh Expo app; whether host-side pairing confirmation needs any wire change; whether Expo can create and use an Android Keystore key that requires user authentication (needed for host-verifiable approvals).
6. **Payload limits.** Confirm the 1 MiB relay payload limit and size realistic snapshots and history.

Exit criteria: written go/no-go per spike, ADR-0002/0004/0008/0009 moved to Accepted or superseded, re-baselined estimate for epics 1–8.

## EPIC-1 — Shared Gentle runtime (15–20d)
Depends on: 0B. Runs in parallel with EPIC-2 and EPIC-3.

Work happens as behavior-preserving, upstream-PR-shaped commits on a local branch of `gentle-shell-gpui` (never pushed until the owner approves).

Milestones:
- **M1:** single session owner outside GPUI with snapshot + ordered-delta subscription; desktop consumes it. Required for EPIC-4.
- **M2:** command dispatcher (prompt, steer, abort), permission request/resolve with atomic one-time resolution, bounded subscriber queues with resync.

Exit criteria:
- The existing desktop regression suite passes unchanged.
- A headless test client and the desktop observe the same session revisions and both can steer it; concurrent permission resolution resolves exactly once.
- No GPUI dependency in the runtime crate (enforced by `cargo tree` check in CI).

## EPIC-2 — Native Rust relay transport and token issuer (10–13d)
Depends on: 0B.

Deliverables:
- Production token issuer in the form chosen at 0B spike 1 (ES256 signing, JWKS, token minting), deployed alongside the self-hosted relay, with signing key in secure storage and a documented rotation procedure. The 0B spike issuer is not reused.
- Host transport: registration with an issuer token, director/cell connection, framing, heartbeat, per-connection sockets, resume tickets and generation, cancellation, backoff with jitter, graceful shutdown.

Exit criteria: integration tests against the unmodified (or 0B-approved) relay and the production issuer in docker-compose cover issuer key rotation without host re-pairing, register, reconnect after relay restart, network drop, oversize frame rejection and clean shutdown; frames match golden fixtures.

## EPIC-3 — E2EE v2 and device pairing (12–15d)
Depends on: EPIC-2.

Deliverables:
- E2EE v2 only; legacy handshakes rejected.
- Pairing via the Orca offer v2 QR, single-use invite, host-side local confirmation before trust is persisted.
- Each device registers an approval public key at pairing; on Android the private key is hardware-backed and requires user authentication per use.
- Device registry in OS-backed secure storage; remote access cannot be enabled when secure storage is unavailable.
- Revocation enforced at the host E2EE layer: revoked device keys rejected, live connections closed, resume tickets invalidated.
- Host identity key rotation procedure.

Exit criteria: Rust passes all 0B golden vectors; the unmodified Orca mobile transport (Node test harness) pairs, exchanges encrypted messages, is revoked and then fails closed; downgrade to legacy is rejected; external crypto review scheduled.

## EPIC-4 — Walking skeleton (5d)
Depends on: EPIC-1 M1, EPIC-3.

Deliverables:
- A minimal Android Expo build using the reused Orca transport.
- Pairing through the EPIC-3 flow, started by a supported host CLI command (`pair`) that prints the QR and requires local confirmation. The command is a permanent, documented feature alongside the GPUI pairing UI from EPIC-7, not a debug bypass.
- Read-only `session.list` and `session.subscribe` streaming a live desktop session over cellular, with deny-by-default workspace allowlist checks already enforced.

Exit criteria: on a physical Android device on cellular, a session started on the desktop streams to the phone, survives a network switch and resyncs after reconnect; pairing without local confirmation and subscribing to a non-allowlisted workspace are both rejected. Everything here is permanent code; there is no debug-only pairing path.

## EPIC-5 — Remote protocol v1 (8d)
Depends on: EPIC-1, EPIC-4.

Deliverables: versioned DTOs with generated TypeScript and JSON Schema; v1 methods from [PROTOCOL.md](PROTOCOL.md); authorization of every method per the PROTOCOL.md table; chunking and pagination under the relay payload limit; idempotency keys; typed error taxonomy; version negotiation.

Exit criteria: contract tests for every method, schema drift check in CI, fuzzed decoder, authorization denial tests for every method.

## EPIC-6 — Gentle Mobile v1, Android (15–20d)
Depends on: EPIC-5.

Deliverables: host and session list, live transcript, prompt, steer, abort, permission approval, reconnect and host-offline states, device unlock gating, internal test distribution (Play internal track).

Exit criteria: scripted end-to-end run on a physical Android device over cellular covering every v1 workflow; approvals display the exact request and are signed over its digest with the user-authentication-bound key; the host rejects unsigned, mis-signed, expired and mismatched approvals.

## EPIC-7 — Desktop remote settings and lifecycle (6d)
Depends on: EPIC-5.

Deliverables (native GPUI): enable/disable remote, relay configuration, pairing with QR and local confirmation, device list and revocation, a persistent remote-control indicator, remote-action audit log, power assertion while remote is active, defined behavior for quit, sleep, lid close and auto-update.

Exit criteria: all remote setup is possible without config files; remote is disabled by default; closing or sleeping the desktop moves mobile to a host-offline state without data loss.

## EPIC-8 — Hardening and release (12–15d)
Depends on: EPIC-6, EPIC-7.

Deliverables: threat-model review against the implementation, fuzzing of frame and DTO decoders, slow-client and resource tests, external crypto review findings addressed, interop CI matrix (pinned relay × pinned mobile transport × host), release automation, Android release build.

Exit criteria: every test in [TESTING_STRATEGY.md](TESTING_STRATEGY.md) passes in CI; no open critical or high findings; signed Android release candidate.

## Totals
v1: 96–115 developer-days (about 12–15 calendar weeks with two engineers). Previous estimate of 60 days excluded the issuer, spikes, external review, distribution and upstream PR latency.

## Post-v1 backlog (not estimated in v1)
iOS, push notifications (content-free wake only), multiple hosts, session create/restore, Git review, subagent monitoring, model and profile selection, Engram, GenUI, roles beyond a single paired-device capability, headless host, hosted relay.
