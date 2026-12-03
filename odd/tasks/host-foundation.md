# Host foundation: EPIC-1 M1 and EPIC-2
This is the first production code: the Gentle Shell bridge read-only stream (EPIC-1 M1) and the native relay transport with our token issuer (EPIC-2). It is built from [docs/IMPLEMENTATION_PLAN.md](../../docs/IMPLEMENTATION_PLAN.md) and the accepted ADRs. Work happens on branch `feat/host-foundation` (local; nothing is pushed without owner approval). EPIC-1 M2 is gated on [the M2 gate](../../spikes/README.md#m2-gate-canonical-definition) and is out of scope here.

## Specs
Quoted from docs/IMPLEMENTATION_PLAN.md.
- S1 (EPIC-1): "Rust feed client (`shell-client` crate) for snapshot, inbox and outbox." In M1 only the read path (snapshot and event stream) is in scope.
- S2 (EPIC-1): "`gentle-remote-bridge` extension package streaming ordered session events with revisions and an epoch."
- S3 (EPIC-1 M1): "**M1:** read-only event stream with snapshot and revisions. Required for EPIC-4."
- S4 (EPIC-1 hardening that applies to M1): "one socket per session (or an ownership-checked path; handle the 104-byte macOS `sun_path` limit) ... bind and startup failures are surfaced, not swallowed; per-connection write backpressure and a replay ring bounded by bytes; `oldest_rev` in `hello`; Rust `peer_cred` check as defence in depth; close on `session_shutdown`, reopen on `session_start` with a new epoch."
- S5 (EPIC-1 exit, M1 part): "Epoch changes when the Gentle Shell process restarts or the session is replaced (`/new`, switch, reload)." Also "two sessions in one agentDir do not interfere."
- S6 (EPIC-2): "Production token issuer in the form chosen at 0B spike 1 (ES256 signing, JWKS, token minting), deployed alongside the self-hosted relay, with signing key in secure storage and a documented rotation procedure. The 0B spike issuer is not reused."
- S7 (EPIC-2): "Host transport: registration with an issuer token, director/cell connection, framing, heartbeat, per-connection sockets, resume tickets and generation, cancellation, backoff with jitter, graceful shutdown."
- S8 (EPIC-2 constraints): "`relayOrigin` is compared by exact bytes with the origin the host dials (the `cellUrl` from `/v1/assign`), never normalized; the `controlResumeSecret` and generation are never persisted, are sent only when rebinding on the same relay process, and are dropped for a plain hello when the relay refuses the rebind; backoff with jitter on `/v1/assign` (503 `host-rate-limited`) and on pre-auth 429; a fresh token per dial and refresh 60–120 s before `exp` with identical identity claims; tokens, invite tokens, resume values and leases are never logged."
- S9 (EPIC-2 exit): "integration tests against the unmodified (or 0B-approved) relay and the production issuer in docker-compose cover issuer key rotation without host re-pairing, register, reconnect after relay restart, network drop, oversize frame rejection (splice closed with 4408 above 8 MiB) and clean shutdown, a refused rebind falling back to a fresh hello, an isolated wrong-purpose token negative (signed with a key in the JWKS, so only the purpose claim is wrong), and a run over TLS against the real public origin; frames match golden fixtures."

## Tasks
- T1 S2, S3, S4, S5: `packages/gentle-remote-bridge` read-only stream (extension) — writer A — done (1e9a54a, review-416f618dcbaba374 approved)
- T2 S1, S3, S4: `crates/shell-client` read path with `peer_cred`, ordered revisions, gap replay and epoch — writer A — done (9ab53ba not due; e6de5fc, review-bc7802dcf86e6357 approved)
- T3 S6: `crates/issuer` (ES256 keygen, JWKS, mint, key in secure storage, rotation) — writer B — done (32a93c2 + fixes c0661c6, 9a815df; review-30914df3ca03e329 approved)
- T4 S7, S8: `crates/relay` host control path (assign, hello, host proof, active, heartbeat, auth-refresh, rebind, backoff) — writer B — done (b37553d, review-c7134bf09393f9cd approved; 99d220f Cargo.lock not due)
- T5 S9: relay integration tests (unmodified relay plus our issuer) — writer B, follow-up — pending
- T6 S1, S5: compatibility test against a real TUI session — follow-up, needs owner — pending

## Log
- L1 (user, 2026-12-03): "go ahead for all 1, 2, 3 points". Point 3 is "start EPIC-1 M1 and EPIC-2".
- L2: Docker is not installed, so EPIC-2 integration tests run the pinned relay natively from source (as spike 1 did). The docker-compose form and the TLS run against a public origin are deferred and recorded as open exit items.
- L3: Layout: the root Cargo workspace (`crates/*`) and `packages/gentle-remote-bridge` (TypeScript) were created by the parent; writers own disjoint crates.
- L4: Parent reran checks: cargo fmt/clippy -D warnings clean, 67 Rust tests, 26 TS tests (20 unit + 6 e2e) green.
- L5: Issuer rotation bug (review-9db767caf2685a30): a pending key could take signing back. Fix 1 (c0661c6) dropped pending keys but its targeted validator found a regression (signing key kept a stale retire time); that lineage ended native_stop_required (one correction allowed). Fix 2 (9a815df) retires the currently signing key relative to the new activation; tests for both traces; fresh review approved.
- L6: Follow-ups from reviews (next units): bridge — /tmp fallback squat DoS, stale-socket unlink race, oversized frame leaves client in dropping state, replay answer larger than per-client bound disconnects the client, surrogate-splitting clip, redaction of message/tool text before mobile; shell-client — cancel safety during gap repair, unchecked revision arithmetic, request write outside timeout, node tests need timeouts/skip; issuer — backwards clock step drops the signing key on rotate, unlocked concurrent rotate, non-atomic keygen, JWKS 500 not logged, SIGTERM; relay — reject http cellUrl/director, bind resume secret to its cell, redact pendingConns in Debug, bound token fetch with timeout+cancel, minimum refresh interval for short-TTL tokens, backoff for sessions that drop right after active, surface permanent failures.
