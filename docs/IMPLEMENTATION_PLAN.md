# Implementation plan

Revised 2026-12-01 after an independent plan review. Scope is the lean v1 defined in [VISION.md](VISION.md#v1-scope); Android ships first. Estimates are ranges in developer-days and are re-baselined at the EPIC-0B go/no-go.

## Dependency graph

```mermaid
flowchart LR
 E0A[0A Paper audit] --> E0B[0B Feasibility spikes]
 E0B --> E1[1 Gentle Shell bridge]
 E0B --> E2[2 Relay transport]
 E2 --> E3[3 E2EE v2 and pairing]
 E1 -->|M1 read-only event stream| E4[4 Walking skeleton]
 E3 --> E4
 E4 --> E5[5 Protocol v1]
 E1 -->|M2 prompt, steer, abort, approvals| E5
 E5 --> E6[6 Android app v1]
 E5 --> E7[7 Host CLI and lifecycle]
 E6 --> E8[8 Hardening and release]
 E7 --> E8
```

EPIC-1 runs in parallel with EPIC-2 and EPIC-3. With two engineers, the first real end-to-end slice (EPIC-4) is reached after the critical path 0A 3 + 0B 10 + EPIC-2 10–13 + EPIC-3 12–15 = 35–41 elapsed days, plus EPIC-4's 5 days: 40–46 working days, about week 8–10 at 5 working days per week.

## Common definition of done
Applies to every implementation epic (1–8). EPIC-0A and 0B have their own exit criteria.
- Exit criteria below are demonstrated by automated tests or a recorded, reproducible run.
- Docs, diagrams and affected ADRs updated in the same change.
- No open critical or high security finding in the epic's scope.
- No upstream change pushed without owner approval (see [UPSTREAM_STRATEGY.md](UPSTREAM_STRATEGY.md)).

## EPIC-0A — Paper audit (3d)
Depends on: none.

Deliverables:
- Complete the source traces still open in [UPSTREAM_AUDIT.md](UPSTREAM_AUDIT.md): director/control/attach/resume state machines, credential flows, E2EE v2 primitives and key schedule, mobile dependency graph.
- Verify the Gentle Shell attach point ([audit pass 2](UPSTREAM_AUDIT.md#audit-pass-2--2026-12-01-gentle-shell-cli-attach-point)): the installed Gentle Shell version ships the gentle-desktop-feed snapshot and the send_prompt/abort inbox, exact inbox filenames, agentDir resolution, and whether a permission-policy hook exists.
- License and attribution decision for each upstream (Orca and Gentle Shell; resolve before any vendoring).

Exit criteria: every integration point has pinned `file:line` evidence and a reuse, port or replace decision; unknowns are listed as 0B spike questions.

## EPIC-0B — Feasibility spikes and go/no-go (10d)
Depends on: 0A.

Spike code lives under `spikes/`, is excluded from production builds and is deleted or rewritten at exit. It is not production architecture.

Spikes and their go/no-go questions:
1. **Self-hosted relay identity.** Minimal ES256 issuer (keypair, static JWKS, token-minting CLI) plus the Orca relay in combined mode via docker-compose. Can a host register against an *unmodified* relay with our own issuer? If not, ADR-0002 falls back to a minimal patched relay fork.
2. **Rust registration.** A Rust client registers, receives a frame and heartbeats against the spike relay.
3. **E2EE v2 vectors.** Golden vectors for handshake, key schedule, counters and framing generated from the pinned TypeScript; a Rust prototype reproduces them byte for byte. Confirms v2-only is viable with the current mobile transport.
4. **Bridge spike.** The `gentle-remote-bridge` extension streams events from a live TUI session to a Rust client over the chosen local channel (unix socket in agentDir, mode 0600, vs files), and proves whether a remote approval can resolve a permission prompt. Go/no-go with fallback: v1 approvals stay terminal-only and the phone shows "approve in terminal"; this is degraded scope and requires owner sign-off. Required decision (not a go/no-go): choose the mechanism protecting the paired-device approval-key registry against same-user tampering (e.g. a macOS Keychain item restricted to the signed `gentle-remote` binary, or terminal confirmation of each new approval key). The decision is recorded before EPIC-1 M2 starts; if no adequate mechanism exists, remote approvals and signed commands fall back to terminal-only (same degraded scope and owner sign-off as above).
5. **Mobile dependency map.** Which Orca mobile modules (transport, encryption, relay credentials, direct-upgrade journal, reconnect controller; audit pass 3 found no modules named 'pairing journal' or 'connection supervisor') build standalone in a fresh Expo app; whether host-side pairing confirmation needs any wire change; whether Expo can create and use an Android Keystore key that requires user authentication (needed for host-verifiable approvals and signed prompts). Also: can the approval public key be registered at the application layer as the first message over the freshly established E2EE v2 channel, so the Orca pairing wire stays unchanged? Fallback if Expo cannot create a user-authentication-bound Android Keystore key: v1 ships without remote approvals or remote prompts (read-only plus "act in terminal"), which is degraded scope and requires owner sign-off.
6. **Payload limits.** Audit pass 3 found an 8 MiB relay frame limit and a 1 MiB control-socket limit; confirm which bounds application payloads on the data path and size realistic snapshots and history against it.

Exit criteria: written go/no-go per spike; each of these ADRs moved to Accepted or superseded as the named spike determines: ADR-0002 (spike 1), ADR-0009 (spike 3), ADR-0015 and ADR-0011 (spike 4), ADR-0008 (spike 5) and ADR-0010 (spikes 4 and 5, because ADR-0010's signed approvals and signed commands depend on the approval-key registry decision in spike 4 and the Keystore and approval-key registration questions in spike 5); re-baselined estimate for epics 1–8.

## EPIC-1 — Gentle Shell bridge (8–10d)
Depends on: 0B. Runs in parallel with EPIC-2 and EPIC-3.

Deliverables:
- Rust feed client (`shell-client` crate) for snapshot, inbox and outbox.
- `gentle-remote-bridge` extension package streaming ordered session events with revisions and an epoch.
- Remote approval path: the extension verifies each approval's device signature and request digest itself (the host check is only a pre-filter; no local peer is trusted) before resolving the prompt. Needs a Gentle Shell permission hook; if missing, a minimal change on a local gentle-shell branch as upstream-PR-shaped commits, never pushed without owner approval.
- Compatibility tests against the pinned Gentle Shell version with a real TUI session.

Milestones:
- **M1:** read-only event stream with snapshot and revisions. Required for EPIC-4.
- **M2:** prompt, steer, abort and approvals, with atomic one-time resolution (terminal and phone resolve a request exactly once). M2 cannot start until the approval-key registry protection mechanism chosen in EPIC-0B spike 4 is recorded.

Exit criteria:
- Compatibility tests pass against the pinned Gentle Shell version and a real TUI session.
- A headless Rust client and the terminal observe the same session revisions; the client can prompt, steer and abort; concurrent permission resolution resolves exactly once.
- Epoch changes when the Gentle Shell process restarts.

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
- Pairing via the Orca offer v2 QR, single-use invite, host-side local confirmation before trust is persisted (confirmation covers the device and its approval-key fingerprint).
- Each device registers an approval public key at pairing; on Android the private key is hardware-backed and requires user authentication per use. The key is registered at the application layer as the first message over the freshly established E2EE v2 channel (the Orca pairing wire stays unchanged), and the host activates the device only after local terminal confirmation that also shows the approval-key fingerprint.
- Device registry in OS-backed secure storage; remote access cannot be enabled when secure storage is unavailable.
- Revocation enforced at the host E2EE layer: revoked device keys rejected, live connections closed, resume tickets invalidated.
- Host identity key rotation procedure.

Exit criteria: Rust passes all 0B golden vectors; the unmodified Orca mobile transport (Node test harness) pairs, exchanges encrypted messages, is revoked and then fails closed; downgrade to legacy is rejected; external crypto review scheduled.

## EPIC-4 — Walking skeleton (5d)
Depends on: EPIC-1 M1, EPIC-3.

Deliverables:
- A minimal Android Expo build using the reused Orca transport.
- Pairing through the EPIC-3 flow, started by `gentle-remote pair` (host CLI), which prints the QR in the terminal and requires local confirmation.
- `gentle-remote allow <workspace>`, which manages the deny-by-default allowlist.
- Both commands are delivered and tested here as a minimal, permanent, documented feature, not a debug bypass. EPIC-7 adds the remaining CLI (enable, disable, status, relay, devices, revoke, deny, audit) and polish.
- Read-only `session.list` and `session.subscribe` streaming a live Gentle Shell terminal session over cellular, with deny-by-default workspace allowlist checks already enforced.

Exit criteria: on a physical Android device on cellular, a session started in a terminal streams to the phone, survives a network switch and resyncs after reconnect; pairing without local confirmation and subscribing to a non-allowlisted workspace are both rejected. Everything here is permanent code; there is no debug-only pairing path.

## EPIC-5 — Remote protocol v1 (8d)
Depends on: EPIC-1, EPIC-4.

Deliverables: versioned DTOs with generated TypeScript and JSON Schema; the DTO allowlist; v1 methods from [PROTOCOL.md](PROTOCOL.md); authorization of every method per the PROTOCOL.md table, including device-key signature verification for `permission.respond`, `session.prompt`, `session.steer` and `session.abort`; the concrete bounds listed in PROTOCOL.md (including approval expiry window and nonce lifetime); chunking and pagination under the relay payload limit; idempotency keys; typed error taxonomy; version negotiation.

Exit criteria: contract tests for every method, schema drift check in CI, fuzzed decoder, authorization denial tests for every method, and rejection tests for missing, invalid, expired and digest-mismatched signatures on every signed method.

## EPIC-6 — Gentle Mobile v1, Android (15–20d)
Depends on: EPIC-5.

Deliverables: session list, live transcript, prompt, steer, abort, permission approval, reconnect and host-offline states, user authentication on the device key for every approval and every prompt, steer and abort, internal test distribution (Play internal track).

Exit criteria: scripted end-to-end run on a physical Android device over cellular covering every v1 workflow; approvals display the exact request and are signed over its digest with the user-authentication-bound key; prompt, steer and abort are signed with the same key and each requires user authentication; the host and the bridge extension reject unsigned, mis-signed, expired and mismatched approvals and unsigned or mis-signed prompt, steer and abort commands.

## EPIC-7 — Host CLI and lifecycle (4–5d)
Depends on: EPIC-5.

Deliverables: the remaining host CLI, `gentle-remote enable|disable|status|relay|devices|revoke|deny|audit` plus polish of `pair` and `allow` (delivered in EPIC-4), opt-in launchd autostart, power assertion while a phone is connected, remote-connected indicator in the Gentle Shell status line via the extension, audit log of remote actions.

Exit criteria: all remote setup is possible from the CLI without editing config files; remote is disabled by default; closing a terminal shows the session as ended on mobile, and sleeping the Mac or stopping the daemon moves mobile to a host-offline state without data loss.

## EPIC-8 — Hardening and release (12–15d)
Depends on: EPIC-6, EPIC-7.

Deliverables: threat-model review against the implementation, fuzzing of frame and DTO decoders, slow-client and resource tests, external crypto review findings addressed, interop CI matrix (pinned relay × pinned mobile transport × host), release automation, Android release build.

Exit criteria: the [TESTING_STRATEGY.md](TESTING_STRATEGY.md) tests that can run in CI pass, and the physical-device end-to-end runs are recorded and reproducible; no open critical or high findings; signed Android release candidate.

## Totals and critical path
Sum of the epic ranges: low 3+10+8+10+12+5+8+15+4+12 = 87; high 3+10+10+13+15+5+8+20+5+15 = 104. v1: **87–104 developer-days**.

Serial critical path: 0A → 0B → EPIC-2 → EPIC-3 → EPIC-4 → EPIC-5 → EPIC-6 → EPIC-8 = 3+10+10+12+5+8+15+12 = 75 low, 3+10+13+15+5+8+20+15 = 89 high: **75–89 days**. EPIC-1 (8–10d) fits inside EPIC-2+3 (22–28d); EPIC-7 (4–5d) fits inside EPIC-6.

The estimate does not budget the external crypto review: EPIC-3 only schedules it and EPIC-8 addresses its findings; the review's calendar wait is outside the estimate.

Calendar: about **15–18 weeks** (75–89 days at 5 working days per week). Assumes two engineers (one on the critical path, one on parallel epics 1 and 7), each critical-path epic counted as elapsed days, no allowance for holidays, review waits or owner decision latency. Re-baselined at the EPIC-0B go/no-go.

## Post-v1 backlog (not estimated in v1)
This is the single authoritative list; ROADMAP.md and VISION.md link here.

iOS, push notifications (content-free wake only), multiple hosts, session create/restore, Git review, subagent monitoring, model and profile selection, Engram, GenUI, roles beyond a single paired-device capability, headless host, hosted relay.
