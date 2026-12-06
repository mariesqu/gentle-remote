# Implementation plan

Revised 2026-12-01 after an independent plan review. Scope is the lean v1 defined in [VISION.md](VISION.md#v1-scope); Android ships first. Estimates are ranges in developer-days; re-baselined at the EPIC-0B exit on 2026-12-03 (see [Totals and critical path](#totals-and-critical-path)).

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
 E1 --> E1M2[1 M2 prompt, steer, abort, approvals]
 E3 -->|registry, M2 exit| E1M2
 E1M2 -->|M2| E5
 E5 --> E6[6 Android app v1]
 E5 --> E7[7 Host CLI and lifecycle]
 E6 --> E8[8 Hardening and release]
 E7 --> E8
```

EPIC-1 runs in parallel with EPIC-2 and EPIC-3. With two engineers, the first real end-to-end slice (EPIC-4) is reached after the critical path 0A 3 + 0B 10 + EPIC-2 10–13 + EPIC-3 17–23 = 40–49 elapsed days, plus EPIC-4's 5 days: 45–54 working days, about week 9–11 at 5 working days per week.

EPIC-1 M2 depends on the EPIC-3 registry; EPIC-3 does not wait for the extension-side check. EPIC-1 M2 owns per-load bridge integration and the bridge-side fail-closed approval tests. The at-most-2-day integration allowance remains inside EPIC-1's 10–13 d range and inside EPIC-4's 5-day window: M2 finishes at day 42–51, EPIC-4 at day 45–54. If M2 exceeds that window, the EPIC-5 start slips by the overrun.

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
5. **Mobile dependency map.** Which Orca mobile modules (transport, encryption, relay credentials, direct-upgrade journal, reconnect controller; the pairing-journal and endpoint-supervisor modules, missed by audit pass 3, do exist at the pin and are in scope) build standalone in a fresh Expo app; whether host-side pairing confirmation needs any wire change; whether Expo can create and use an Android Keystore key that requires user authentication (needed for host-verifiable approvals and signed prompts). Also: can the approval public key be registered at the application layer as the first message over the freshly established E2EE v2 channel, so the Orca pairing wire stays unchanged? Fallback if Expo cannot create a user-authentication-bound Android Keystore key: v1 ships without remote approvals or remote prompts (read-only plus "act in terminal"), which is degraded scope and requires owner sign-off.
6. **Payload limits.** Audit pass 3 found an 8 MiB relay frame limit and a 1 MiB control-socket limit; confirm which bounds application payloads on the data path and size realistic snapshots and history against it.

Outcome (closed 2026-12-03): all six spikes GO, spike 4 with a Gentle Shell change on a local branch. The registry mechanism (design B) was not an EPIC-0B exit decision: it is the owner decision of 2026-12-04 that closed the M2 gate, on spike 4 evidence. Verdict table, evidence and follow-ups: [spikes/README.md](../spikes/README.md). ADR-0002, 0008, 0009, 0011 and 0015 are Accepted; ADR-0010 is Accepted (the [M2 gate](../spikes/README.md#m2-gate-canonical-definition) closed on 2026-12-04 with design B, owner [L20](../odd/tasks/epic-0b-spikes.md)).

Exit criteria: written go/no-go per spike; each of these ADRs moved to Accepted or superseded as the named spike determines: ADR-0002 (spike 1), ADR-0009 (spike 3), ADR-0015 and ADR-0011 (spike 4), ADR-0008 (spike 5) and ADR-0010 (spikes 4 and 5, because ADR-0010's signed approvals and signed commands depend on the approval-key registry decision in spike 4 and the Keystore and approval-key registration questions in spike 5); re-baselined estimate for epics 1–8.

## EPIC-1 — Gentle Shell bridge (10–13d)
Depends on: 0B. Runs in parallel with EPIC-2 and EPIC-3.

Deliverables:
- Rust feed client (`shell-client` crate) for snapshot, inbox and outbox.
- `gentle-remote-bridge` extension package streaming ordered session events with revisions and an epoch.
- Remote approval path: the extension verifies each approval's device signature and request digest itself (the host check is only a pre-filter; no local peer is trusted) before resolving the prompt. The Gentle Shell permission hook (`requestToolConfirmation` in `extensions/gentle-ai.ts`; first resolver wins, allow-once or deny only) is carried as upstream-PR-shaped commits on a local gentle-shell branch, never pushed without owner approval; seed: [spikes/04-bridge/gentle-shell-hook.patch](../spikes/04-bridge/gentle-shell-hook.patch). Auto mode and `ask_user` prompts are outside it.
- Bridge hardening required by the spike 4 review: one socket per session (or an ownership-checked path; handle the 104-byte macOS `sun_path` limit); pending permissions keyed by session, not a single process-wide slot; the bridge verifies device signatures itself and never broadcasts a value usable as approval (the spike broadcast the nonce and accepted `permission.resolve` from any same-uid client); bind and startup failures are surfaced, not swallowed; per-connection write backpressure and a replay ring bounded by bytes; `oldest_rev` in `hello`; Rust `peer_cred` check as defence in depth; close on `session_shutdown`, reopen on `session_start` with a new epoch.
- Compatibility tests against the pinned Gentle Shell version with a real TUI session (the spike used a faux-model harness only).

Milestones:
- **M1:** read-only event stream with snapshot and revisions. Required for EPIC-4.
- **M2:** prompt, steer, abort and approvals, with atomic one-time resolution (terminal and phone resolve a request exactly once). **M2 is unblocked:** the [M2 gate](../spikes/README.md#m2-gate-canonical-definition) closed on 2026-12-04 with design B ([ADR-0010](adr/0010-authorization.md)); the registry itself is implemented in EPIC-3, so the bridge verifies signatures against the registry that EPIC-3 delivers, and the M2 exit criteria below cannot pass before the EPIC-3 registry exists. If the owner later rejects the mechanism, remote approvals and signed commands fall back to terminal-only with owner sign-off.

Exit criteria:
- Compatibility tests pass against the pinned Gentle Shell version and a real TUI session.
- A headless Rust client and the terminal observe the same session revisions; the client can prompt, steer and abort; concurrent permission resolution resolves exactly once.
- Epoch changes when the Gentle Shell process restarts or the session is replaced (`/new`, switch, reload).
- A same-uid client that is not the host cannot resolve a permission prompt without a valid device signature; two sessions in one agentDir do not interfere.
- M2 exit: verify the full signed chain and device list each time approval keys are loaded using the real EPIC-3 verifier. Missing or invalid state, unsigned edits after start, and chain/signature or device-list mismatches must refuse every approval and signed prompt, steer and abort. ADR-0017 supersedes the local Keychain anchor; host-side rollback checks use the running retained head and, across restarts, a connecting trusted phone pin. The bridge must still verify device signatures itself.

## EPIC-2 — Native Rust relay transport and token issuer (10–13d)
Depends on: 0B.

Deliverables:
- Linux-only production token issuer in the form chosen at 0B spike 1 (ES256 signing, JWKS, token minting), deployed alongside the self-hosted relay, with signing key in secure storage and a documented rotation procedure. The 0B spike issuer is not reused.
- Host transport: registration with an issuer token, director/cell connection, framing, heartbeat, per-connection sockets, cancellation, backoff with jitter, graceful shutdown.

Spike constraints ([spikes/README.md](../spikes/README.md)): `relayOrigin` is compared by exact bytes with the origin the host dials (the `cellUrl` from `/v1/assign`), never normalized; the `controlResumeSecret` and generation are never persisted, are sent only when rebinding on the same relay process, and are dropped for a plain hello when the relay refuses the rebind; backoff with jitter on `/v1/assign` (503 `host-rate-limited`) and on pre-auth 429; a fresh token per dial and refresh 60–120 s before `exp` with identical identity claims; tokens, invite tokens, resume values and leases are never logged. Seed: `spikes/02-rust-registration/src/proof.rs` and its vector tests (spike code itself is not reused).

Exit criteria: integration tests against the unmodified (or 0B-approved) relay and the production issuer in docker-compose cover issuer key rotation without host re-pairing, register, reconnect after relay restart, network drop, oversize frame rejection (splice closed with 4408 above 8 MiB) and clean shutdown, a refused rebind falling back to a fresh hello, an isolated wrong-purpose token negative (signed with a key in the JWKS, so only the purpose claim is wrong), and a run over TLS against the real public origin; frames match golden fixtures.

## EPIC-3 — E2EE v2 and device pairing (17–23d)
Depends on: EPIC-2.

Deliverables:
- E2EE v2 only; legacy handshakes rejected.
- Pairing via the Orca offer v2 QR, single-use invite, host-side local confirmation before trust is persisted (confirmation covers the device and its approval-key fingerprint).
- Each device registers an approval public key at pairing; on Android the private key is a hardware-backed P-256 key and requires user authentication per use. Our own RPC (Orca's `registerDeviceKey` is Ed25519-only and Ed25519 is software-only on the test device) carries the algorithm (`ecdsa-p256`), the SPKI public key and the Android key attestation chain (required), as the first application message over the freshly established E2EE v2 channel (the Orca pairing wire stays unchanged; the capability is advertised in `host.info`). Until the host activates the device it accepts only `host.info` and registration; everything else returns `unauthorized` ([PROTOCOL.md](PROTOCOL.md#v1-methods-and-authorization)). Registration is a two-step exchange: the host issues a single-use challenge, then verifies the chain to pinned Google attestation roots with the revocation status list, the challenge bound into the attestation, attestation and keymaster security level TEE or StrongBox, user authentication required per use (timeout 0), purpose SIGN, EC P-256, and the attested app id and signing certificate of Gentle Mobile; it fails closed otherwise ([ADR-0010](adr/0010-authorization.md)). Activation needs local terminal confirmation that shows the approval-key fingerprint and the attested security level, never displayed through the phone-facing channel.
- Registry: PRs #28–#29, #35–#36 and #38 deliver the verifier, pluggable passphrase P-256 signer, atomic writer and host-trust checks. [ADR-0017](adr/0017-platform-agnostic-host-signing-key.md) replaces Secure Enclave and the Keychain reader with a locally entered passphrase and phones as the cross-restart anchor. A running gate can reject rollback against its retained head; after restart a trusted phone must connect to detect a consistent rollback.
- Phone pin library: PR #30 verifies extension of the pinned digest, counter and registry public key. EPIC-5 owns the wire fields and persistent key/pin storage; EPIC-6 owns the refusal screen and user-facing integration.
- Device proof and revocation: PR #41 binds the transcript-authenticated connection key to the verified approval key, denies absent devices, closes revoked sessions and fails closed on duplicate keys ([ADR-0020](adr/0020-device-authentication-and-revocation.md)). Production transport integration, resume tickets and phone connection-key storage move to EPIC-5.
- Host identity: PR #39 implements private-file storage and registry-signed handover under [ADR-0019](adr/0019-host-identity-key-storage-and-rotation.md); the production handover wire field and app integration are not shipped.
- Host platform scope: native macOS, Linux and Windows, no WSL. The issuer remains Linux-only. The [ADR-0018 shared-secret handshake](adr/0018-local-channel-handshake.md) is implemented (W2/W3, PR #40). The Windows named-pipe transport (W4/W5) is planned and not yet built. Once built, it will stay off by default until the W8 run on real Windows hardware passes. W6 owns Windows build verification.
- Estimate: The 2–3 d Keychain ACL/reader placeholder (host-foundation L19, confirmed in EPIC-3 L6) is superseded, not delivered. Keep EPIC-3 at 17–23 d as a planning allowance: phone-anchor startup and reconnect checks, the portable passphrase signer, device-proof revocation, signed host-key handover and cross-platform handshake work replaced the narrower baseline. This is not measured effort and excludes the remaining Windows work; see the proposed addition under [Totals and critical path](#totals-and-critical-path).

Exit: [T25 exit check](../odd/tasks/epic-3-e2ee-pairing.md#exit-check) tracks every original exit item and its evidence. PR #42 passes the opt-in Orca module interop scenario with a registration stub. Production registration over the channel is not proven and T19 has no positive Android attestation from a real device. [T24 is done](attended/t24-evidence-2026-12-06.md): the agent-driven rerun passed on a real terminal at the owner's request; human presence was observed only in AT1–AT2b of the owner's run. T26 awaits the owner; the external review must cover `argon2` and the current `chacha20poly1305` line. EPIC-3 is not signed off.

## EPIC-4 — Walking skeleton (5d)
Depends on: EPIC-1 M1, EPIC-3.

**Proposed, not adopted ([owner kept the current figures, L3](../odd/tasks/epic-4-walking-skeleton.md#l3)): 14–21 developer-days** (current: 5d). [Owner decisions (L2)](../odd/tasks/epic-4-walking-skeleton.md#l2): EPIC-4 takes the Android Keystore P-256 approval-key module (with real Samsung attestation and unchanged activation rules) from EPIC-6, and only the minimum read-only transport, device authentication, revocation and pin integration from EPIC-5. `allow <workspace>` sets signed per-phone access: select the sole paired phone automatically, or use `--device <name>` when multiple phones are paired. After a network switch, perform a fresh E2EE v2 handshake, re-prove device identity, recheck trust, revocation and workspace access, and resubscribe from a fresh snapshot plus revision/epoch. Resume tickets remain in EPIC-5.

Deliverables:
- A minimal Android Expo build using the reused Orca transport. First task: a real standalone Expo build and typecheck of the reused module subset (spike 5 ran only an import-closure analysis; `react-native-libsodium` needs a dev client) and the vendor-or-extract decision ([ADR-0008](adr/0008-orca-mobile.md)).
- Pairing through the EPIC-3 flow, started by `gentle-remote pair` (host CLI), which prints the QR in the terminal and requires local confirmation.
- `gentle-remote allow <workspace>`, which manages the deny-by-default allowlist.
- Both commands are delivered and tested here as a minimal, permanent, documented feature, not a debug bypass. EPIC-7 adds the remaining CLI (enable, disable, status, relay, devices, revoke, deny, audit) and polish.
- Read-only `session.list` and `session.subscribe` streaming a live Gentle Shell terminal session over cellular, with deny-by-default workspace allowlist checks already enforced.

Exit criteria: on a physical Android device on cellular, a session started in a terminal streams to the phone, survives a network switch and resyncs after reconnect; pairing without local confirmation and subscribing to a non-allowlisted workspace are both rejected. Everything here is permanent code; there is no debug-only pairing path.

## EPIC-5 — Remote protocol v1 (8d)
Depends on: EPIC-1, EPIC-4.

**Proposed, not adopted (L3): 4 developer-days** (current: 8d; 4d credit for moved work). Per [owner decisions (L2)](../odd/tasks/epic-4-walking-skeleton.md#l2), the minimum read-only transport, device authentication, revocation and pin pieces below are delivered in EPIC-4, not repeated here. EPIC-5 retains resume tickets, steer, abort and approvals, and the remaining daemon and full v1 contract work.

Deliverables: production daemon integration for device proofs, resume tickets and revocation, phone connection-key and pin storage, host identity handover wire schema; versioned DTOs with generated TypeScript and JSON Schema; the DTO allowlist; v1 methods from [PROTOCOL.md](PROTOCOL.md); authorization of every method per the PROTOCOL.md table, including device-key signature verification for `permission.respond`, `session.prompt`, `session.steer` and `session.abort`; the concrete bounds listed in PROTOCOL.md (including approval expiry window and nonce lifetime); `host.info` returns the registry head digest and counter, plus the records after a pinned counter when called with `since_counter` (not honoured before activation: a pending device gets the head only; at most the maximum records per response, paged by `since_counter`), and the wire field and schema the phone pin uses: at pairing the phone receives the full canonical head record in the `head_record` field of the `host.info` result and accepts the record's registry public key only if the SHA-256 of that record equals the head digest the operator confirmed against the terminal fingerprint; the `since_counter` bound is exclusive (records with a greater counter); the optional `pinned_record` field (returned when the request sets `include_pinned: true`, which the phone sets only on the first page of an extension check; conditions in the PROTOCOL.md `since_counter` semantics), the `include_head` flag and the paging cursor are as defined in [PROTOCOL.md](PROTOCOL.md#registry-head-and-phone-pin) (EPIC-5 owns the wire field and pin storage; the pin library is EPIC-3 and refusal UX is EPIC-6); chunking and pagination under the relay payload limit (the 8 MiB frame limit bounds the data path; `session.history` pages are at most 1 MiB per frame and a snapshot is one frame; an oversize frame closes the whole splice with 4408, so the host never sends one); device-key signatures are ECDSA P-256 over SHA-256, DER-encoded, with a domain-separation tag; the attestation chain at registration is verified by EPIC-3 (signature checks here assume only registered, attested keys); idempotency keys; typed error taxonomy; version negotiation.

Exit criteria: contract tests for every method, schema drift check in CI, fuzzed decoder, authorization denial tests for every method, rejection tests for missing, invalid, expired and digest-mismatched signatures on every signed method, a `host.info` contract test for the head digest, counter, the records returned for `since_counter` (the per-response bound with pagination) and the `include_pinned` and `include_head` flags, with these cases (rules in the [`since_counter` semantics](PROTOCOL.md#registry-head-and-phone-pin), not restated here):
  - activated, `include_pinned` set, valid `since_counter`: `pinned_record` present;
  - activated, `include_pinned` set, no `since_counter`: no `pinned_record`;
  - activated, `include_head` set, with a valid `since_counter` or with none: `head_record` present;
  - activated, `include_pinned` or `include_head` unset: the corresponding field absent;
  - activated, unknown `since_counter`: the `invalid` error, nothing returned;
  - pending device, any parameters including an unknown `since_counter`: head only, no error;

  plus a history page over 1 MiB rejected before send.

## EPIC-6 — Gentle Mobile v1, Android (18–25d)
Depends on: EPIC-5.

**Proposed, not adopted (L3): 15–20 developer-days** (current: 18–25d). Per [owner decisions (L2)](../odd/tasks/epic-4-walking-skeleton.md#l2), the Android Keystore P-256 approval-key Expo module below, including its real Samsung attestation check, moves to EPIC-4 (3–5d transferred). EPIC-6 consumes the module for signed v1 workflows rather than rebuilding it.

Deliverables: a local Expo module for the Android Keystore P-256 approval key (create, public key, sign behind BiometricPrompt, delete, attestation; Kotlin; est. 3–5 dev-days per spike 5, included in this range) whose exported API never signs intent-supplied data: it signs only the canonical request that the module itself rebuilds from the displayed request and nonce; `minSdk` ≥ 30 (required for the per-use auth parameters API, `setUserAuthenticationParameters`, with device credential and a CryptoObject; [spikes/05-android/RESULT.md](../spikes/05-android/RESULT.md)); key invalidation and re-registration policy; the refusal screen when the host registry does not extend the phone pin (no signed message is sent to that host), using the EPIC-3 library and EPIC-5 wire fields and pin storage; session list, live transcript, prompt, steer, abort, permission approval, reconnect and host-offline states, user authentication on the device key for every approval and every prompt, steer and abort, internal test distribution (Play internal track). Include an in-app open-source licences screen with the Orca MIT notice.

**Design direction:** Follow the Gentle Shell and Gentle Desktop look and feel. The read-only design reference is [Gentle Desktop (`gentle-shell-gpui`) at `6809785a2ac1a139e18f8f8eebaa76e4eefbeaa6`](https://github.com/Gentleman-Programming/gentle-shell-gpui/tree/6809785a2ac1a139e18f8f8eebaa76e4eefbeaa6): `docs/design-system.md` (principles, colour tokens, typography, spacing, motion, brand and icons), `docs/design-tokens.svg`, and `crates/app/themes` (`Gentle.json` and other themes). Use Orca Mobile and T3 Code Mobile (only if open source; check its licence first) as inspiration for interaction patterns only. Do not copy UI code, assets, names or text.

Exit criteria: scripted end-to-end run on a physical Android device over cellular covering every v1 workflow; approvals display the exact request and are signed over its digest with the user-authentication-bound key; prompt, steer and abort are signed with the same key and each requires user authentication; the host and the bridge extension reject unsigned, mis-signed, expired and mismatched approvals and unsigned or mis-signed prompt, steer and abort commands.

## EPIC-7 — Host CLI and lifecycle (5–6d)
Depends on: EPIC-5.

Deliverables: setup and `devices`/`revoke`/`allow`/`deny` print the terminal fingerprint (registry head) after each change (the registry itself is EPIC-3; no code-signing identity or re-key flow, superseded by design B, [ADR-0010](adr/0010-authorization.md)); the remaining host CLI, `gentle-remote enable|disable|status|relay|devices|revoke|deny|audit` plus polish of `pair` and `allow` (delivered in EPIC-4), opt-in launchd autostart, power assertion while a phone is connected, remote-connected indicator in the Gentle Shell status line via the extension, audit log of remote actions.

Exit criteria: all remote setup is possible from the CLI without editing config files; remote is disabled by default; closing a terminal shows the session as ended on mobile, and sleeping the Mac or stopping the daemon moves mobile to a host-offline state without data loss.

## EPIC-8 — Hardening and release (12–15d)
Depends on: EPIC-6, EPIC-7.

Deliverables: threat-model review against the implementation, fuzzing of frame and DTO decoders, slow-client and resource tests, external crypto review findings addressed, interop CI matrix (pinned relay × pinned mobile transport × host), release automation, Android release build.

Exit criteria: the [TESTING_STRATEGY.md](TESTING_STRATEGY.md) tests that can run in CI pass, and the physical-device end-to-end runs are recorded and reproducible; no open critical or high findings; signed Android release candidate.

## Totals and critical path

**Proposed, not adopted (EPIC-4 rebaseline; [owner kept the current figures until EPIC-4 is partly built, L3](../odd/tasks/epic-4-walking-skeleton.md#l3)).** The [task estimate](../odd/tasks/epic-4-walking-skeleton.md#estimate-proposed-pending-owner-confirmation) proposes 14–21d for EPIC-4, 4d for EPIC-5 and 15–20d for EPIC-6, excluding owner time and the separate Windows addition. The 4d and 3–5d transfers themselves are neutral; remaining EPIC-4 re-estimation adds 2–7d: low `14 + 4 + 15 − (5 + 8 + 18) = 2`, high `21 + 4 + 20 − (5 + 8 + 25) = 7`. Proposed v1: **100–128 developer-days** (current 98–121); proposed critical path: **85–109 days** (current 83–102), since all three epics are serial. Current totals and schedule below remain the baseline until confirmation.
Sum of the epic ranges: low 3+10+10+10+17+5+8+18+5+12 = 98; high 3+10+13+13+23+5+8+25+6+15 = 121. v1: **98–121 developer-days** (unchanged at T25; see EPIC-3's revised scope; the pre-placeholder historical baseline was 96–118).

**Proposed Windows addition — pending owner confirmation.** W4 (bridge named-pipe transport, ~250 lines): 1–1.5 d; W5 (`shell-client` named-pipe client, ~250 lines): 1–1.5 d; W6 (Windows build check, after the owner's decision): 0.5–1 d; W8 (attended run on real Windows hardware): 0.5 d owner time. Total: 3–4.5 person-days (2.5–4 developer-days + 0.5 owner-day). v1 without the addition: **98–121 developer-days**; with it: **100.5–125 developer-days + 0.5 owner-day (101–125.5 person-days)**. W4/W5 are off the v1 critical path unless Windows is a release requirement; the current critical path remains **83–102 days**. If Windows becomes a release requirement, recalculate the critical path with the Windows gates.

Serial critical path: 0A → 0B → EPIC-2 → EPIC-3 → EPIC-4 → EPIC-5 → EPIC-6 → EPIC-8 = 3+10+10+17+5+8+18+12 = 83 low, 3+10+13+23+5+8+25+15 = 102 high: **83–102 days** (historical pre-placeholder baseline: 81–99). EPIC-1 (10–13d) fits inside EPIC-2+3 (25–33d); EPIC-7 (5–6d) fits inside EPIC-6.

The estimate does not budget the external crypto review: EPIC-3 only schedules it and EPIC-8 addresses its findings; the review's calendar wait is outside the estimate.

Calendar: about **17–20 weeks** (83–102 days at 5 working days per week, rounded to the nearest week: 16.6 and 20.4). Assumes two engineers (one on the critical path, one on parallel epics 1 and 7), each critical-path epic counted as elapsed days, no allowance for holidays, review waits or owner decision latency.

### Re-baseline after EPIC-0B (2026-12-03)
Before: 87–104 days total, critical path 75–89 days (15–18 weeks). After: 96–118 and 81–99 (16–20 weeks). Changes: EPIC-1 8–10 → 10–13 (carries the Gentle Shell hook and the bridge hardening the spike 4 review required: per-session socket and pending permissions, signature verification in the bridge, startup errors, backpressure); EPIC-3 12–15 → 15–20 (approval-key registration RPC with mandatory attestation verification, pending-device state, Keychain-protected registry with rollback counter, re-key and fail-closed reads, replaced on 2026-12-04 by the Secure Enclave chained registry; it was 14–18 at the exit and grew 1–2 days when the exit review made attestation mandatory, judgement not measured); EPIC-6 15–20 → 18–25 (local Expo Keystore module, 3–5 days per spike 5, plus signing-surface and `minSdk` work); EPIC-7 4–5 → 5–6 (identity creation, binary signing, re-key at setup; superseded 2026-12-04, see below). EPIC-2, 4, 5 and 8 are unchanged: spikes 1, 2 and 6 confirmed the planned scope (EPIC-2 gains a seed from spike 2 but also the reconnect fallback, TLS run and isolated negatives; net no change). Only the Expo module figure is a spike number; the other deltas are estimator judgement on work the spikes identified, not measured. **2026-12-04 gate closure (design B): no estimate change (judgement).** The Secure Enclave chained registry replaces the HMAC Keychain item, rollback counter and local-identity work in EPIC-3, and adds the presence-signed chain, rotation proof of possession, anchor and the phone pin check; EPIC-7 loses identity creation, signing and re-key (about 1 day) and gains only the fingerprint output; the pin work is split once: library in EPIC-3, wire field in EPIC-5, storage and refusal screen in EPIC-6 (a small amount each, counted in that epic only). These are taken as offsetting inside the existing ranges, so ranges, totals (96–118), critical path (81–99) and calendar (16–20 weeks) stay as above; EPIC-7 stays 5–6 (not critical path) as slack for the added fingerprint output. **Follow-up review (2026-12-04):** the EPIC-1 M2 dependency on the EPIC-3 registry and the bridge's verification on every load were recomputed above: no estimate change (the M2 integration, at most 2 days, is attributed to EPIC-1 and absorbed by its 10–13d range, and fits inside EPIC-4's 5 days; for what the 2 days cover see [the dependency graph](#dependency-graph)). If the owner later rejects the mechanism, EPIC-1 M2 and the signed-approval parts of EPIC-3, EPIC-5 and EPIC-6 shrink to terminal-only scope and this estimate is re-run. **Placeholder (2026-12-04, owner request):** what the 2 days cover (dependency graph) is now carried by a 2–3 day item in EPIC-3 (15–20 → 17–23d), so the figures in this section are superseded for the totals: sum 96–118 → 98–121, critical path 81–99 → 83–102 days, calendar 16–20 → 17–20 weeks. **Confirmed 2026-12-04 (owner chose the own Keychain path):** the item is the extension's own Keychain access path, kept at 2–3 d; totals 98–121 and 83–102 unchanged.

## Post-v1 backlog (not estimated in v1)
This is the single authoritative list; ROADMAP.md and VISION.md link here.

iOS, push notifications (content-free wake only), multiple hosts, session create/restore, Git review, subagent monitoring, model and profile selection, Engram, GenUI, roles beyond a single paired-device capability, headless host, hosted relay.

- Replace the vendored Orca phone plumbing with our own implementation.
