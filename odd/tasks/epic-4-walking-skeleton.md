# EPIC-4: Walking skeleton
Plan for a permanent, read-only Gentle Remote slice: an existing Gentle Shell terminal session streams over an outbound E2EE v2 relay connection to Gentle Mobile on a physical Android phone. Based on the [implementation plan](../../docs/IMPLEMENTATION_PLAN.md#epic-4--walking-skeleton-5d) (5 developer-days), EPIC-1 M1 and the EPIC-3 exit, using the EPIC-2 relay and issuer. No Gentle Desktop, replacement session runtime, or test-only pairing path. EPIC-1 M2 can run in parallel; EPIC-5 still depends on full EPIC-1 and EPIC-4. The attended run is on a Mac host; it does not qualify Windows or WSL.

## Specs
Quoted verbatim from the implementation plan and governing ADR and protocol rules. ADR-0018 and ADR-0020 are marked Proposed in-tree; their recorded constraints are not permission to move work across epic boundaries.

- S1 (plan, EPIC-4): “A minimal Android Expo build using the reused Orca transport. First task: a real standalone Expo build and typecheck of the reused module subset (spike 5 ran only an import-closure analysis; `react-native-libsodium` needs a dev client) and the vendor-or-extract decision ([ADR-0008](../../docs/adr/0008-orca-mobile.md)).”
- S2 (plan, EPIC-4): “Pairing through the EPIC-3 flow, started by `gentle-remote pair` (host CLI), which prints the QR in the terminal and requires local confirmation.”
- S3 (plan, EPIC-4): “`gentle-remote allow <workspace>`, which manages the deny-by-default allowlist.”
- S4 (plan, EPIC-4): “Both commands are delivered and tested here as a minimal, permanent, documented feature, not a debug bypass. EPIC-7 adds the remaining CLI (enable, disable, status, relay, devices, revoke, deny, audit) and polish.”
- S5 (plan, EPIC-4): “Read-only `session.list` and `session.subscribe` streaming a live Gentle Shell terminal session over cellular, with deny-by-default workspace allowlist checks already enforced.”
- S6 (plan, EPIC-4): “on a physical Android device on cellular, a session started in a terminal streams to the phone, survives a network switch and resyncs after reconnect; pairing without local confirmation and subscribing to a non-allowlisted workspace are both rejected. Everything here is permanent code; there is no debug-only pairing path.”
- S7 ([ADR-0008](../../docs/adr/0008-orca-mobile.md)): “Vendoring versus an extracted package is decided in EPIC-4. The spike ran an import-closure analysis, not a standalone Expo build; EPIC-4 starts with that build. `react-native-libsodium` needs a dev client, not Expo Go.” And: “Reused modules keep attribution and are pinned; interop CI exercises them against the Rust host.”
- S8 ([ADR-0012](../../docs/adr/0012-outbound-only.md)): “No VPN, tunnel or inbound host port.”
- S9 ([ADR-0015](../../docs/adr/0015-attach-to-gentle-shell-cli.md)): “Existing feed (snapshot, inbox, outbox) plus our own extension package `gentle-remote-bridge` loaded in each TUI session for the live event stream and remote approvals.”
- S10 ([ADR-0017](../../docs/adr/0017-platform-agnostic-host-signing-key.md)): “Presence means typing the passphrase at the local terminal for each pairing, revocation or rotation; nothing signs without it.” “The passphrase is never read from the phone-facing channel.” And: “The host refuses remote access when a connecting phone has seen a newer head or a different key.”
- S11 ([ADR-0018](../../docs/adr/0018-local-channel-handshake.md)): “On Unix the existing checks still run in their existing order (socket file, connect, peer uid) and the handshake follows them.” And: “Until W8 passes, Windows remote access stays disabled by default.”
- S12 ([ADR-0020](../../docs/adr/0020-device-authentication-and-revocation.md)): “Serialize authorization and session registration together with reload. Reload after every committed registry change, and admit no new sessions between the commit and its reload. The transport adapter must close real connections before `close_device` returns.” And: “Production transport integration is deferred to the EPIC-5 host daemon; the end-to-end transport test remains in T23. The phone key storage choice and resume tickets are deferred to EPIC-5.”
- S13 ([PROTOCOL, authorization](../../docs/PROTOCOL.md#v1-methods-and-authorization)): “Every method checks pairing state and revocation before dispatch; every method except `host.info` also checks the workspace allowlist.” The `session.list` row requires “paired, not revoked; allowlisted workspaces only”; `session.subscribe` / `unsubscribe` requires “paired, not revoked; workspace allowlisted”.
- S14 (PROTOCOL, pre-activation allowlist; EPIC-3 S22): “A device that is paired but not yet activated (no local terminal confirmation of its approval key) may call exactly two methods: `host.info` and the approval-key registration method (see [Approval-key registration](../../docs/PROTOCOL.md#approval-key-registration)). Every other method, including `session.list`, returns `unauthorized` and has no side effect.”
- S15 (PROTOCOL, state sync): “Snapshot at revision N followed by ordered deltas N+1. Subscribe with last revision and session epoch; replay bounded history or send fresh snapshot. The bridge extension produces the revisions and the session epoch. The epoch changes when the Gentle Shell process restarts or whenever the extension cannot guarantee delta continuity. Atomic snapshot/subscription boundary; detect gaps, duplicates and epoch changes. No raw Pi event mapping is duplicated on mobile. Serialize only explicit remote DTOs; exclude secrets.”
- S16 ([ADR-0002](../../docs/adr/0002-reuse-orca-relay.md)): “Option 1: unmodified relay plus our own minimal ES256 issuer.” “The issuer authorizes routing only and is never part of E2EE trust.”
- S17 (plan, EPIC-2): “Linux-only production token issuer in the form chosen at 0B spike 1 (ES256 signing, JWKS, token minting), deployed alongside the self-hosted relay, with signing key in secure storage and a documented rotation procedure. The 0B spike issuer is not reused.”

## Tasks
Each implementation row is a separate batch targeting up to about 400 authored lines including tests; split rather than defer a security check if a batch grows. T1 starts first; VPS and phone preparation can run in parallel. Later-numbered prerequisites are linked by task ID. T32–T34 implement the resolved Q5 decision; the Q6 implementation detail below still gates T18. Do not ship a stub in place of a blocked gate.

| Task | Specs | Scope | Role | Lines | Days | Depends on | Status |
|---|---|---|---|---:|---:|---|---|
| T1 | S1, S7 | Build and typecheck a standalone Android Expo dev client for the pinned Orca transport, E2EE, credential, pairing and reconnect closure; verify build/runtime imports, licenses and sodium loading in an emulator, not just the spike-5 import report. | writer | ~350 | 1–1.5 | none (EPIC-3 T23 harness) | done (this PR) |
| T2 | S1, S7 | Present vendor vs extract with build evidence, update path, attribution and divergence; record the owner decision in ADR-0021. | writer | ~100 | 0.5–1 | T1, owner ADR review | done (this PR) |
| T3 | S8, S16, S17 | Write reproducible deployment scripts and runbook for pinned unmodified Orca relay and `crates/issuer` on Linux; cover TLS/WSS, canonical origin, JWKS, private issuer key, firewall and rollback. | writer | ~350 | 0.75–1 | EPIC-2 | done (this PR) |
| T3b | S8, S16, S17 | Docker Compose deployment behind an existing Traefik (owner VPS path) | writer | ~400 | — | T3 | done (Compose render, image builds, rollback and activation verified on the owner's VPS; [L11](#l11)) |
| T4 | S8, S16, S17 | Provision the owner's VPS and provide authorized deployment access; verify public TLS and only documented ingress is exposed. | owner | ~0 | 0.25–0.5 | T3b (existing Traefik), otherwise T3 | done (TLS/WSS and no new relay/issuer exposure verified; pre-existing Coolify listener noted in [L11](#l11)) |
| T5 | S1, S7 | Enable USB debugging on the Samsung and authorize the Mac; install and launch the T1 dev client with the owner. | owner | ~0 | 0.25 | T1 | done (physical Samsung; logcat self-check PASS, [L13](#l13)) |
| T6 | S2, S4, S10, S14 | Add native `gentle-remote pair`: terminal offer v2 QR, expiring single-use invite, real registration and attestation, local approval-key fingerprint/security-level confirmation and passphrase before signing trust; test refusal and cancellation. Acceptance ([L20](#l20)): generate the T34 connection key with the host's live pairing challenge, send its attestation chain with the proof, and confirm the host admits it. | writer | ~400 | 0.75–1 | EPIC-3 exit | host slices 1–3 done ([L21](#l21)); `gentle-remote init` creates the identity, signer and registry for the A22 run; real-device A22 pairing passed 2026-12-08 over the self-hosted relay on Wi-Fi ([L26](#l26)); cellular check deferred to the demo |
| T7 | S3, S4, S10, S13 | Implement `gentle-remote allow <workspace> [--device <name>]` over the signed per-phone registry schema (T18). Select the sole paired phone automatically; require a unique name when multiple phones are paired. Refuse zero phones, unknown or ambiguous names, and invalid workspaces without changing trust; test isolation and persistence. | writer | ~350 | 0.5–0.75 | T6, T18 | dropped ([L29](#l29): a paired phone sees all live sessions on this Mac, ADR-0024) |
| T8 | S2, S8, S10, S12 | Wire outbound relay control and data attach to `relay`, `host-identity`, `host-trust` and `e2ee`; exercise E2EE v2 only over the pinned relay, with no inbound listener. | writer | ~400 | 0.75–1 | T3, T6 | pending |
| T9 | S2, S10, S12, S14 | Wire transcript-bound connection-device proof (distinct from the approval key) to real revocation and connection closure; serialize admission and registry reload, and test invalid proof, live closure and denied reconnect. | writer | ~400 | 0.75–1 | T7, T8, T33 | pending |
| T10 | S5, S9, S11, S13–S15 | Add read-only `session.list` using existing session discovery/feed and explicit DTOs (the allowlist filter is dropped by L29). | writer | ~300 | 0.5–0.75 | EPIC-1 M1, T9 | done (an activated device lists all live sessions; [L35](#l35)) |
| T11 | S5, S9, S11, S13–S15 | Bridge `session.subscribe` through the authenticated `shell-client` stream; check workspace before any snapshot or event, carry epoch and revision, clean up on unsubscribe/disconnect, and test denied subscriptions. | writer | ~400 | 0.75–1 | T10 | done (this PR; read-only `session.subscribe` / `unsubscribe` over the shell-client stream, [L35](#l35)) |
| T12 | S1, S2, S7, S10, S12, S14 | Build mobile scan-and-pair using the chosen connection-key storage, real attested approval-key registration and initial registry pin; show waiting, refused and confirmed states without granting access from the phone. T35 supplies native UI reference flows without changing pairing or transport. | writer | ~400 | 0.75–1 | T2, T5, T9, T22, T25, T34 | pending |
| T13 | S5, S13, S15 | Build Gentle Mobile's session list and live read-only view from the wire DTOs; no controls or duplicate raw event mapping. The skeleton screens already follow the Gentle Shell look; the read-only design reference is Gentle Shell Desktop (`Gentleman-Programming/gentle-shell-gpui` at `99602367`, UI reference only): `docs/design-system.md` (principles, colour tokens, typography, spacing, motion, brand and icons), `docs/design-tokens.svg`, and `crates/app/themes` (`Gentle.json` and other themes). T35 supplies the PWA reference flows; the live view remains read-only. | writer | ~350 | 0.75–1 | T11, T12 | pending |
| T14 | S6, S10, S12, S13, S15 | On network switch, do a new E2EE v2 handshake; re-prove device identity and recheck the pin, revocation and per-phone workspace access before receiving a fresh snapshot and revision/epoch. Discard stale data; no resume ticket. Acceptance ([L20](#l20)): prove a real relay reconnect while the phone remains locked using the T34 connection key. | writer | ~400 | 0.75–1 | T13, T25 | T14a, T14b1, T14b2 done; T14c built (T14c-1 `c0e46ee`, T14c-2 `50e84fb`, runbook in this PR; [L39](#l39)); the owner's A22 run is pending ([L36](#l36), [L38](#l38)). Original note: The per-phone workspace recheck is dropped (ADR-0024, L29), and "no resume ticket" means no E2EE session resumption: the relay resume credential still dials the relay |
| T15 | S1–S17 | Verify the deployed slice and rehearse positive/negative cases, including per-phone isolation; publish exact prompts, timeouts, stop points and redacted evidence checklist before the exit run. | verify | ~200 | 0.5–0.75 | T4, T5, T14, T24, T26 | pending |
| T16 | S2–S6, S8, S13–S15 | Run the attended cellular and network-switch exit checklist on the owner's Samsung. | owner | ~0 | 0.5 | T15 | pending |
| T17 | S1–S17 | Finish `pair`/`allow` and deployment docs; link redacted evidence by exit criterion, leave unsupported claims pending, and record any approved epic-scope changes. | writer | ~200 | 0.25–0.5 | T16 | pending |
| T18 | S3, S4, S10, S13 | Specify canonical workspace IDs and signed per-phone workspace entries, with owner-reviewed ADR/schema work as needed; extend the existing registry writer and verified loader, with no shadow store. | writer | ~400 | 0.5–0.75 | EPIC-3 exit, Q6 | dropped ([L29](#l29), ADR-0024; per-folder limits may return after the demo) |
| T19 | S2, S12 | Prepare a throwaway Android connection-key capability probe and redacted output checks; do not reuse it in production. | writer | ~200 | 0.5–0.75 | T1 | done (this PR) |
| T20 | S2, S12 | Samsung key capability probe: run T19 on the owner's phone before choosing connection-key storage or proof. | owner | ~0 | 0.25 | T5, T19 | done (`run.sh` exited 0; redacted result and uninstall, [L13](#l13)) |
| T21 | S2, S10, S14 | Approval-key Expo module, part 1: implement Kotlin Keystore lifecycle (generate P-256, public key, delete), minSdk ≥ 30 and per-use authentication policy. | writer | ~400 | 0.75–1.25 | T2 | done (this PR; emulator refusals and A22 TEE PASS, L17) |
| T22 | S2, S10, S14 | Approval-key Expo module, part 2: bind key generation and returned attestation chain to the real host challenge; pass attested SPKI and chain through EPIC-3 registration and fail closed on invalid proof. | writer | ~400 | 0.75–1.25 | T6, T21 | pending (real-device pairing with live challenge and attestation chain passed 2026-12-08, [L26](#l26); remaining T22 work unchanged; QR scan and deep-link prefill added, [L27](#l27)) |
| T23 | S2, S10, S14 | Approval-key Expo module, part 3: BiometricPrompt/CryptoObject-gated signing of a canonical displayed request rebuilt by the module, never intent-supplied bytes; test no-auth refusal, per-use auth and tamper rejection. No remote approval UI or RPC. | writer | ~400 | 1–1.5 | T21 | done (this PR; per-use fingerprint check with the T41 sheet) |
| T24 | S2, S10, S14 | Verify genuine Samsung attestation through the production registrar, terminal fingerprint/security-level prompt, fail-closed negatives and per-use authentication; record sanitized evidence. | verify | ~200 | 0.5–1 | T12, T22, T23, T26 | pending |
| T25 | S10, S12, S14–S15 | Wire the minimum read-only registry pin exchange and storage using `host-trust` and the `phone-pin` reference: bind initial pin to the confirmed head, and refuse a non-extending chain on reconnect; retain S14 before activation. | writer | ~400 | 0.75–1.25 | T8, T9 | done (T25a, T25b; wired by T14b2, [L38](#l38)) |
| T26 | S2, S10, S14 | Attend the early real-attestation and per-use-authentication check on the Samsung; terminal confirmation remains local. | owner | ~0 | 0.25 | T12, T22, T23 | pending |
| T27 | S1, S7 | Build and test the deterministic re-vendor script: resolve runtime, platform and type dependencies from declared roots, copy pinned Git blobs and the MIT licence unchanged, and emit the path/checksum manifest. Reject missing or unexpected inputs. | writer | ~130–200 | — | T2 | done (this PR) |
| T28 | S1, S7 | Add required integrity and upstream-provenance CI, including pass and drift-rejection tests. Verify the exact path set and bytes against the pin; keep upstream fetching out of builds and test setup. | writer | ~70–110 | — | T27 | done (this PR), CI wiring pending owner |
| T29 | S1, S7 | Switch the mobile resolver, Metro and TypeScript to the in-tree pin. Preserve the app-local lazy entry, locked dependency resolution and explicit types; update build instructions and release notices. | writer | ~50–90 | — | T28 | done (this PR; L8) |
| T30 | S1, S7 | Switch the EPIC-3 T23 Node harness to the same pin with its own pinned lockfile and a frozen, scripts-disabled install; preserve the test-only secure-random shim and Rust interop assertions. | writer | ~70–120 | — | T28 | done (this PR; L8) |
| T31 | S1, S7 | Verify Android typecheck, Metro export, dev-client build and emulator self-check from a clean clone, and run EPIC-3 T23 against the Rust host in CI. Add live Android relay binary-frame correctness and performance parity checks for stock versus patched WebSocket receive. | writer | ~100–160 | — | T29, T30, T8 | pending |
| T32 | S2, S12 | Draft the owner-reviewed ADR-0020 amendment: replace the Ed25519 connection-device proof with ECDSA P-256 (SHA-256), bound to the same E2EE v2 transcript hash and purpose, with a distinct versioned Gentle proof domain and no Ed25519 fallback. Specify DER SPKI for the P-256 public key and strict ASN.1 DER signatures to use standard Android Keystore/JCA encodings directly and avoid a phone-side raw conversion. Document the wire and signed-registry format impact and address ADR-0009 compatibility and review. | writer | ~90 | 0.25–0.5 | T20, Q5 (resolved) | done (this PR) |
| T33 | S2, S12 | Implement host verification of the new connection-device proof in `crates/e2ee/src/proofs.rs` (`authenticate_device`); update affected device-key consumers and reuse the signed registry path. In `crates/registration`, add the pairing-bound connection-key challenge and proof/SPKI-to-attestation binding using a separate `crates/attestation` policy; fail closed without changing approval-key registration. Add interoperable positive vectors and rejection vectors for wrong purpose, transcript or key, high-S, malformed DER and legacy proofs; test attestation refusal for challenge or key mismatch and unavailable revocation status.<br>**T33a:** P-256 verification, registry v2, vectors and T23; exceeds about 400 authored lines because all key fixtures and the Node harness change together. **T33b:** registration challenge and connection-key attestation. This batch keeps the production gate, Rust refusal fixtures, and guarded T23 fixture adaptation together; Node fixture and Android client work are outside its boundary. | writer | ~250 | 0.5–0.75 | T32 (owner-reviewed amendment) | done (T33a PR #59; T33b this PR; T23 interop 4/4 with the guarded connection-key attestation bypass, L16) |
| T34 | S1, S2, S7, S12 | Implement the phone-side Android Keystore P-256 connection key, attestation and transcript-bound proof. Reuse T21 without changing approval policy. Require non-exportable hardware backing and no user authentication or unlocked-device requirement; normalize to low-S with a vetted library. Verify the vectors and locked/unlocked signing against the host verifier. Per [L20](#l20), the live challenge and chain submission/host admission moved to T6 and the real locked relay reconnect moved to T14. | writer | ~250 | 0.25–0.75 | T21, T32 (owner-reviewed amendment), T33 (vectors and host pairing challenge) | done (phone-side A22 evidence, [L19](#l19)) |
| T35 | S1, S5, S7, S15 | **Native UI reference from Gentle Shell Desktop's PWA** — port the inbox, transcript, composer, pending-question and reconnect flows into the T12/T13 design. Use the upstream web event-folding tests as reference cases; the walking skeleton remains read-only with no new transport. | writer | PROPOSED ~150–250 | PROPOSED 0.5–1 | T12 | pending |
| T36 | S5, S8, S13–S15 | **Desktop session source** — add a read-only Rust host adapter for the Desktop local server (list, attach, snapshot, events), translating to our revision/epoch DTOs. Local socket only; no hub, web, SSH, Tailscale or pairing listeners. | writer | PROPOSED ~300–400 | PROPOSED 1–2 | T10, T11; after walking skeleton | pending |
| T37 | S8, S13 | **Optional content-free push** — send a generic wake signal through an optional self-hosted ntfy-style service. Fetch details over E2EE; no title, machine name, session or question ID, deep link, action or other identifying content in the payload. | writer | PROPOSED ~200–300 | PROPOSED 1–2 | T38; in the demo path ([L31](#l31)) | pending |
| T38 | S13, L23, L28 | **`gentle-remote serve`, slice 1** — foreground host command: outbound relay control, a paired phone reconnects and proves its connection key through the revocation gate, and an activated device gets `host.info` with the registry head (`include_head`). Every other method is `unauthorized`; unknown, pending and revoked devices are refused, and a reload that removes a device closes its connection. `host.info` is exempt from the allowlist, so this precedes T18/T7. Host side of T8, T9 and T25; unblocks A3b. | writer | ~400 | 1–2 | T6 | pending |
| T39 | L23, L28 | **Signed reply** — the phone signs `session.prompt` with the biometric approval key (T23); the host verifies signature, freshness, nonce and allowlist before writing to the Gentle Shell feed inbox. | writer | PROPOSED ~400 | PROPOSED 1–2 | T11, T23 | pending |
| T40 | L23, L28 | **Gentle Shell approval hook** — on a local gentle-shell branch (never pushed without owner approval), a tool-confirmation hook pauses for a remote answer; bridge M2 exposes pending confirmations. Then proposed to Alan. | writer | PROPOSED ~300 | PROPOSED 1–2 | T11 | pending |
| T42 | L29 | **`gentle-remote revoke`** — remove a paired phone: select it by fingerprint prefix or label, confirm in the terminal, sign the registry change with the passphrase; `serve` closes its live connection on reload. Use it to remove the older duplicate A22 entry (L27). | writer | PROPOSED ~300 | PROPOSED 0.5–1 | T38 | done (this PR; list, select, confirm, passphrase-signed removal, pinned serve test; the "added at head" column is not shown because the registry does not record it) |
| T43 | L29 | **Production-ready mobile UI design** — design directions (gentle-design) for pairing by scan, the session list of all live sessions, the live session view, reply composer, approval sheet with biometric prompt, and reconnect and locked states. Alan's Gentle Shell Desktop PWA is the baseline (T35); native Android features; a clean UI in the spirit of Orca and T3 Code, with no copied UI. The owner reviews before T12/T13 build it. | writer | PROPOSED design only | PROPOSED 1–2 | — | pending |
| T44 | L29 | **Demo video for Alan** — once the full demo works (pair, watch, locked reconnect, reply, approve), record it on the A22 with Maestro. | inline | — | 0.25 | T37, T39, T41, T43, T45 | pending |
| T45 | T38 | **Resume credential at pairing** — T38b found that `pair` installs no relay resume credential, so a real phone cannot reconnect through the relay after pairing (the pinned `serve` tests install one themselves). At activation the host mints a random resume token, installs its hash on the relay control socket (`newResumeTokenHash`), and sends the token to the phone inside the sealed activation result; the phone stores it with its pairing record and presents it on reconnect. Rotation and revocation follow the relay contract. | writer | PROPOSED ~300 | PROPOSED 1 | T38 | pending |
| T46 | L32 | **Host fetches its own relay passes** — `serve` obtains fresh routing tokens from a small authenticated mint endpoint on the self-hosted issuer, using a host credential created at `init`, instead of an SSH mint loop. Exposes a mint path that was internal only, so it needs an ADR and its own security review. | writer | PROPOSED ~400 | PROPOSED 1–2 | T38 | ADR-0025 accepted |
| T41 | L23, L28 | **Signed approval** — the phone rebuilds and shows the canonical tool request, signs `permission.respond` with the biometric approval key; the host verifies it and answers the T40 hook. | writer | PROPOSED ~400 | PROPOSED 1–2 | T23, T40 | pending |

**T28:** `node scripts/vendor/orca.mjs verify` checks the snapshot without an upstream checkout. CI wiring pending owner decision.

**ADR-0021 implementation batches** (upper estimates, authored lines only): snapshot tooling and verification (T27–T28, ~310 lines); consumer switches and validation (T29–T31, ~370 lines). These estimates do not change the day baseline.

**Reuse boundary:** `protocol` is the local bridge wire, not the full remote DTO contract. Keep the existing `gentle-remote-bridge` extension, `shell-client` Unix peer/file checks and ADR-0018 handshake, and `registry-writer` verification and ordered signed writes. `relay-it`, `interop-host` and `packages/interop-harness` are evidence, not production adapters. L2 supersedes the EPIC-5 deferral quoted in S12 only for the minimum permanent read-only transport, device authentication, revocation and pin integration. EPIC-5 retains resume tickets, the rest of the production protocol (including signed steer, abort and approval RPCs), final generated DTOs and full handover/pin contract coverage. EPIC-6 retains signed-workflow screens, refusal UX and distribution. EPIC-7 retains remaining CLI and lifecycle polish. No production stubs, downgrade, duplicate session owner or Windows transport work.

## Estimate (proposed, not adopted; see L3)

- EPIC-4 work breakdown: prior 9.25–13.25 developer-days + 3–5 for T21–T24 (transferred once from EPIC-6) + 0.5–0.75 for T18 + 0.5–0.75 for T19 + 0.75–1.25 for T25 = **14–21 developer-days**, plus **1.5–1.75 owner-days** (15.5–22.75 person-days). This breakdown predates Q5. T32–T34 add an estimated **1–2 developer-days** for the P-256 connection proof (ADR, host and phone). The addition is proposed only, outside the figures below, pending re-measurement per [L3](#l3); the implementation-plan baseline is unchanged.
- EPIC-5 transfer: **4 developer-days** as a planning credit for the minimal transport and device-auth/revocation adapter (~2 d, T8–T9), initial/fresh pin integration (~1.25 d, T25 and its call sites), and connection-key handling in mobile pairing/reconnect (~0.75 d, portions of T12/T14). These days are already in the EPIC-4 breakdown; do not add them again. Resume tickets, signed mutations, full contract and generated schemas stay in EPIC-5.
- Current → proposed: EPIC-4 **5 → 14–21**, EPIC-5 **8 → 4** (8 − 4), EPIC-6 **18–25 → 15–20** (18 − 3, 25 − 5) developer-days.
- Transfers alone are neutral. The re-estimated read-only work leaves a residual **+2–7 developer-days**: low `14 + 4 + 15 − (5 + 8 + 18) = 2`; high `21 + 4 + 20 − (5 + 8 + 25) = 7`. Proposed v1 **100–128 developer-days** (98 + 2, 121 + 7); proposed serial critical path **85–109 days** (83 + 2, 102 + 7) because EPIC-4 → EPIC-5 → EPIC-6 are all serial. Owner time, decision waits and the separate Windows proposal are excluded. The current baselines remain in place until the owner confirms the proposal.

## Owner-run plans

Before each run, the writer or verifier gives the owner the exact commands or taps, expected messages, wait limits and safe stop instructions. Never ask the owner to infer a pass from a task ID. Do not record QR contents, keys, tokens, passphrases, raw transcripts or personal identifiers. If an expectation is not met, stop the checklist and record the failed step rather than accepting a new trust prompt or retrying blindly.

### T4 — Provision the Linux VPS

Completed on 2026-12-06 using T3b's [Docker owner-run table and commands](../../deploy/relay-docker/README.md). The [T3 dedicated-host alternative](../../deploy/relay/README.md) was not exercised in this run. See [L11](#l11) for evidence.

| Step | Result |
|---|---|
| 1. Provision and connect | Done: the agent used owner-authorized SSH to the existing Coolify VPS; DNS was proxied and deployment settings stayed private. |
| 2. Deploy and verify | Done: Compose rendered, both images built, and the second activation passed. The operator Mac verified public TLS/WSS and that JWKS was not publicly routed. |
| 3. Check exposure and recovery | Done: the first install failed closed and rollback stopped the services while retaining volumes. No relay or issuer ports were published and no wildcard listeners were added. The firewall and pre-existing Coolify listener were left unchanged. |

### T5 — Enable USB debugging and install the dev client

Completed on 2026-12-06 using the [Samsung owner-run table](../../spikes/06-samsung-keys/README.md). See [L13](#l13) for the physical-phone dev-client result.

### T20 — Samsung key capability probe

Completed on 2026-12-06 using the [Samsung owner-run table](../../spikes/06-samsung-keys/README.md). The physical-phone result in [L13](#l13), not the emulator run in [L12](#l12), informed Q5.

### T26 — Early approval-key attestation and authentication

| Step | What you will see | What you do | What a pass looks like |
|---|---|---|---|
| 1. Register | Dev client, terminal QR, approval-key fingerprint and reported security level; exact prompts and wait limits filled in before the run. | Scan, wait for real attestation verification, compare the expected fingerprint, and confirm only at the terminal. | Production registrar accepts the real Samsung chain; pending access is denied before confirmation, and trust is not written on refusal. |
| 2. Check per-use auth | Test-only verifier for a synthetic displayed request, with prompts and cancellation behavior filled in before the run. | Authenticate once, then cancel the next authentication. | First canonical request verifies, the cancelled request is not signed, and no production remote approval operation was exposed. |

### T16 — Attended Samsung cellular exit run

| Step | What you will see | What you do | What a pass looks like |
|---|---|---|---|
| 1. Set up | Exact host startup, `allow` example, fixture workspaces, app build ID and wait limits filled in before the run. | Start two synthetic Gentle Shell sessions, one explicitly allowed and one unlisted. Disconnect USB; turn Wi-Fi off and leave mobile data on. | Phone is on cellular and the host is ready using only outbound relay access. |
| 2. Reject pairing | First terminal QR and a local confirmation prompt; exact text, expected phone refusal and cancellation keys filled in before the run. | Scan the QR but decline at the terminal; do not type the registry passphrase. | No trust is written and no session data appears. The pending device cannot list or subscribe. |
| 3. Pair successfully | A fresh QR and the expected local identity/fingerprint prompt; exact comparison and passphrase sequence filled in before the run. | Scan the new QR, check the presented identity against the prepared expectations, confirm locally and enter the passphrase only at the host when prompted. | The phone is activated through the approved path and the list only shows the allowed workspace. |
| 4. Verify live view and denial | Synthetic markers and a verifier-prepared request for the unlisted workspace; exact controls and expected typed denial filled in before the run. | Open the allowed session and produce the first agreed marker in the terminal. With the verifier, attempt the unlisted subscription even though the app hides that workspace. | Marker arrives over cellular; the unlisted request receives no snapshot, metadata or deltas. |
| 5. Switch networks and check resync | Reconnecting indication and an agreed cellular → Wi-Fi → cellular switch procedure; expected revision/epoch evidence and timeout filled in before the run. | Switch networks with the verifier, produce a second marker during the confirmed interruption and a third after reconnect. | The app reconnects under the same approved device identity, rebuilds from a valid snapshot and revision, then streams new deltas with no stale or duplicate markers. |
| 6. End the run | Named foreground processes and exact shutdown points filled in before the run. | After the verifier records the result, use Ctrl+C only on the named foreground host process(es); stop earlier on a wrong fingerprint or if any check exceeds its wait limit. | The verifier records pass/fail for every row; no private transcript or trust material is captured. Revoke USB authorization or disable debugging when no further install is needed. |

## Open questions

1. **Approval key — Resolved (L2).** Build the P-256 approval-key module in EPIC-4 and verify real Samsung attestation without changing S14.
2. **Reconnect — Resolved (L2).** Fresh authenticated E2EE v2 connection and snapshot/revision/epoch; resume tickets remain EPIC-5.
3. **Estimate — Deferred (L3).** The owner kept the current figures; re-measure the proposal once part of EPIC-4 is built, without weakening the exit criteria.
4. **Integration — Resolved (L2).** Move only the minimal read-only transport, device authentication, revocation and pin work to EPIC-4.
5. **Connection-key storage — Resolved ([L13](#l13)).** "P-256 in hardware on every phone (Recommended)". Use a separate Keystore connection key, not the P-256 approval key. T9 and T12 depend on the new proof work in T32–T34.
6. **Folder access — Resolved (L2).** Signed per-phone workspaces; select the sole paired phone automatically or use `--device <name>` with multiple phones. **Open implementation detail (Q6, blocks T18):** confirm the canonical workspace identity against the Gentle Shell feed and the handling of moves or aliases; use an existing stable feed ID if available, otherwise propose a verified canonical path identity. A method name or lossy alias cannot stand in for a folder.

## Exit check

| Spec | Status | Evidence and gaps |
|---|---|---|
| S6 — Physical Android on cellular: terminal session streams live | pending | T16 steps 1, 3–4; owner and verifier record synthetic markers, no USB or LAN dependency. |
| S6, S15 — Survives a network switch and resyncs after reconnect | pending | T14 tests and T16 step 5; fresh authenticated channel and snapshot with revision/epoch, then ordered live deltas. |
| S2, S6, S10, S14 — Pairing without local confirmation rejected | pending | T6 tests and T16 step 2; no trust write or session data. |
| S3, S5, S6, S13 — Non-allowlisted subscription rejected | pending | T10–T11 tests and T16 step 4; hidden from list and direct subscribe denied. |
| S1, S4, S6–S8, S11–S12, S16–S17 — Permanent code, no debug pairing path | pending | T1–T15, T17–T18, T21–T26 and T32–T34: tested dev-client subset and ADR, real relay/issuer, tested documented CLI, E2EE v2, authenticated local stream real Samsung attestation and active revocation; no fixtures in the production path. |

## Log
- L1 (2026-12-05, owner): Relay host: “A Linux VPS I own or will rent”. Android phone: “Samsung Galaxy, Android 14 or later”. App build: “Locally on this Mac, installed over USB (Recommended)”. For attended tests: “if you need me to run a test as human, please explain me what to do, because you said "run T24", I did, but I had zero visibility of what was expected and when accept and when break with crtl+c, thats why I asked you to run it. But I can do it if you share the plan before hand”.

### L2

Owner decisions (2026-12-05):
- **Approval key:** "Build the key module now (Recommended)". Move 3–5 developer-days from EPIC-6 to EPIC-4, with no rule or project-total change from the transfer. Exercise real attestation on the Samsung early.
- **Reconnect:** "Full reconnect + fresh screen (Recommended)". Use a new E2EE v2 handshake, re-prove device identity, recheck trust, revocation and workspace access, then apply a fresh snapshot plus revision/epoch. Resume tickets stay in EPIC-5.
- **Integration:** "Minimal read-only part in EPIC-4 (Recommended)". Move only read-only transport, device authentication, revocation and pin pieces; EPIC-5 retains steer, abort and approvals and shrinks by the transferred effort.
- **Folder access:** "Per phone (Recommended)". Each phone has its own allowed folders. With one paired phone select it automatically; otherwise use `--device <name>`.

### L3
Owner decision (2026-12-05) on the proposed rebaseline (EPIC-4 5 → 14–21, EPIC-5 8 → 4, EPIC-6 18–25 → 15–20, v1 98–121 → 100–128, critical path 83–102 → 85–109): "Keep the old figures for now" ("The new ones stay marked as proposed until EPIC-4 is partly built and better measured."). The current figures remain authoritative; the proposal is re-measured after part of EPIC-4 is built. The scope decisions in L2 stand.

### L4
T1 build evidence (S1, S7; commands run from `apps/gentle-mobile/` unless specified). Node 24.22.3, pnpm 12.23.0, Expo 58.0.22, React Native 0.88.1, react-native-libsodium 1.7.0, Expo dev client 58.0.18, TypeScript 7.0.2 and Homebrew JDK 17. Interim read-only checkout reference at `8e2fc8760f659832fbe5e1d948526348839034f4` uses the T23 lookup order. No Orca files vendored or modified. Direct dependency licensing and Orca MIT attribution: [app README](../../apps/gentle-mobile/README.md).

- `pnpm install`: exit 0 after allowing only the sodium postinstall to unpack native libraries (initial exit 1: `ERR_PNPM_IGNORED_BUILDS`). `pnpm install --frozen-lockfile`: exit 0. `pnpm typecheck` (`tsc --noEmit` via the checkout-aware project wrapper): exit 0 for the app and Orca source closure.
- `ANDROID_HOME=/opt/homebrew/share/android-commandlinetools npx expo prebuild --platform android`: exit 0. Generated `android/` is ignored. `EXPO_NO_TELEMETRY=1 npx expo export --platform android --output-dir android/metro-check`: exit 0; 779 modules, 2.6 MB Hermes bundle, with a Metro file-resolution fallback warning for `@noble/hashes/crypto.js`.
- From `apps/gentle-mobile/android/`: `ANDROID_HOME=/opt/homebrew/share/android-commandlinetools JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home GRADLE_USER_HOME="$PWD/.gradle-user" ./gradlew --no-daemon assembleDebug -PreactNativeArchitectures=arm64-v8a -Pandroid.builder.sdkDownload=false`: exit 1 at project configuration (`NDK not configured`). Expo reports compile SDK 37, build-tools 37.0.0 and NDK 27.1.12297006; the Android Gradle plugin's diagnostic suggests its preferred NDK 28.2.13676358. NDK/CMake provisioning is outside this run's authorized SDK package list.
- No SDK packages installed during the initial run. After the owner provisioned the listed SDK packages, rerunning the exact `assembleDebug` command above exited **1** after 1m 35s at `:expo:compileDebugJavaWithJavac`: `Failed to find Build Tools revision 36.0.0`. The SDK has Build Tools 35.0.0 and 37.0.0; 37.0.0 did not satisfy this Expo task. No additional packages were installed. Expected APK: `apps/gentle-mobile/android/app/build/outputs/apk/debug/app-debug.apk`; not produced, so no size. Planned AVD `gentle-mobile-api34` was not created or booted, and no PASS/FAIL line was collected. `adb devices` showed no devices; the ADB server started by that check was stopped and no emulator, Metro or Gradle daemon remained. Owner follow-up: provision Build Tools 36.0.0, then build and use the debug client with local Metro via `adb reverse` for the API 34 run.

**T1 follow-up — Orca mobile patch inventory** (pin's `mobile/pnpm-workspace.yaml` and `mobile/patches/`; none applied):

| Patch | Change | Dependency in reused transport |
|---|---|---|
| `react-native@0.88.1` | iOS Fabric text recycle/dictation/composition fixes; WebSocket opt-in `orcaBinaryAsBase64` emits `{base64}` instead of eagerly decoded `ArrayBuffer`. | Text changes: no. Relay E2EE opts into the WebSocket fast path, but `websocketPayloadToUint8` also handles stock RN `ArrayBuffer`; not a source-level requirement for binary receive. Verify live binary E2EE frame parity and performance before adopting or dropping the patch; T1's local self-check does not open a socket. |
| `react-native-libsodium@1.7.0` | Uses the bridgeless proxy runtime to install libsodium JSI on iOS. | No for Android; revisit for iOS. |
| `react-native-webview@14.0.1` | Requires main-frame string messages (including Apple history bridge) and loosens WebView prop typing. | No; no WebView in this transport subset. |
| `react-native-gesture-handler@3.4.0` | Handles web pointer releases outside a removed capture target. | No; web UI only. |
| `@xterm/addon-webgl@0.20.0-beta.329` | Fixes shader fallback and atlas clearing/rebuild; adds rasterized font diagnostics. | No; terminal rendering only. |
| `sprintf-js@1.1.3` | Clamps floating-point formatting precision. | No transport dependency on the patched behavior. |
| `braces@3.0.3` | Caps brace parsing/expansion/compilation/stringification nesting. | No transport dependency on the patched behavior. |
| `deepmerge@4.3.1` | Keeps own `__proto__` keys as data without changing the merged object's prototype. | No transport dependency on the patched behavior. |
| `glob@13.0.6` | Fixes abort callback flow and changes JS entry points. | No transport dependency on the patched behavior. |
| `minimatch@10.2.5` | Bounds globstar-parent expansion and skips quadratic deduplication for large pattern sets. | No transport dependency on the patched behavior. |
| `picomatch@2.3.2`, `picomatch@4.0.7` | Simplifies or guards potentially expensive repeated extglob patterns. | No transport dependency on the patched behavior. |

**T1 completion:** The owner installed `build-tools;36.0.0` (188 MB as reported) and reported `assembleDebug` passed. Verified the resulting APK at `apps/gentle-mobile/android/app/build/outputs/apk/debug/app-debug.apk` is **63,929,558 bytes**. Reused the owner's `bash /tmp/t1-emu/run.sh` driver with `gentle-mobile-api34` (Android 14, ARM64): boot complete, APK installed, and the dev-client deep link loaded local Metro via `adb reverse`. Each driver invocation exited 0; the logcat line, not the driver's exit code, determines self-check success.

- Baseline with error logging: `Gentle Mobile self-check FAIL`; Metro failed to resolve a lazy bundle entry outside the app root (`mobile-relay-e2ee-link`). The later sodium install log was a separate parallel import, not a readiness race. The fix uses one app-local lazy entry with static imports of the same pinned Orca modules and libsodium. The Android sodium entry installs JSI during module evaluation (`ready` is a no-op). Failures log the first line of the error message separately, not the error object or fixture data.
- Mutation check: after requiring the decrypted byte count to be one too high, logcat emitted `12-06 00:09:41.313  3151  3577 E ReactNativeJS: Gentle Mobile self-check FAIL` and `Native libsodium round trip mismatch`. The mutation was reverted.
- Final rerun after reverting: `12-06 00:10:19.531  3346  3711 I ReactNativeJS: Gentle Mobile self-check PASS`. `pnpm typecheck`: exit 0. The AVD was retained; the emulator, Metro and ADB were shut down. No SDK packages were installed in this run.

### L5
T2 (S1, S7): [ADR-0021](../../docs/adr/0021-orca-module-reuse.md) is drafted (Proposed), awaiting owner decision. The full [per-file inventory](../../docs/adr/0021-orca-closure-inventory.txt) is separate from the ADR. In isolated `/tmp` app copies, 65 runtime files (6,260 lines) passed Android Metro export (780 modules, 2.6 MB Hermes) but failed `pnpm typecheck` with 26 missing-module and 23 implicit-any diagnostics. Excluding the vendor directory left the same 49 diagnostics. Adding required modules reached a passing fixed point of 1,274 files (124,262 lines) in 12 rounds. The generated declaration boundary passed the app check with 399 declaration files (35,712 lines), or 464 files (41,972 lines) with runtime files included, but generation used the full graph. The ADR recommends the unmodified full snapshot rather than maintaining the generated boundary. Both scratch directories were verified absent after the experiments. No source, tooling or patches changed; live Android binary parity, T23 and clean-clone validation remain follow-up work.

### L6
Owner decision (2026-12-06, T2): "Copy Orca's files in, unchanged (Recommended)". [ADR-0021](../../docs/adr/0021-orca-module-reuse.md) is Accepted effective at merge; implementation and validation are pending in T27–T31.

### L7
Owner instructions (2026-12-06):
- "remember that since we are copying files, check the license, since if it MIT then we need to reference ORCA to avoid issues, and remember we planning to build our own app, so for testing is okay, but the final objective is have something unique and original"
- "perfect it is clear now that code is plumbing, so Im okay to that, I thought we were copying the full mobile app. We can get inspire from orca mobile app and T3 code mobile app (if avaialble as opensource), but the design should follow gentle-shell and gentle-desktop taste"
- Replacement timing: "After v1 (Recommended)" for replacing the vendored phone plumbing with our own implementation.
- T27 follow-up: re-vendoring records the same credential-free HTTPS URL for equivalent SSH and HTTPS origins, avoiding false snapshot drift.

### L8
Owner decision (2026-12-06, T30): "Give the test its own version list (Recommended)". Option description: "Like the app already does: the test lists only the libraries the copied plumbing needs, at Orca's exact versions, in its own lockfile. Small, no extra Orca files, matches the app's setup."

T29/T30 (S1, S7): both consumers read the same in-tree pin. Mobile removed the upstream override; Metro, explicit TypeScript types and the app-local lazy entry still use the app’s locked dependencies. T23 needs only `@noble/hashes` 1.8.0, `tweetnacl` 1.0.3 and `zod` 4.6.7 from Orca’s mobile lockfile. The imported pairing schema, crypto primitives and shared handshake use none of the 12 patched packages; the fixture uses Node’s WebSocket and the test-only `expo-crypto` shim. Scratch staging for Orca sources and dependencies is no longer needed.

- Working tree: `cd apps/gentle-mobile && pnpm typecheck` with the override unset exited 0. `npx expo export --platform android --output-dir "$scratch"` from the app exited 0 (780 modules, 2.6 MB Hermes bundle; existing `@noble/hashes/crypto.js` export warning).
- `bash packages/interop-harness/scripts/prepare-orca.sh` exited 0 (`--frozen-lockfile --ignore-scripts`, three dependencies). After `. "$HOME/.cargo/env"`, `cargo test -p gentle-remote-interop-host --test interop -- --ignored --nocapture` exited 0 (one Rust test passed, all four T23 PASS lines).
- `node scripts/vendor/orca.mjs verify` exited 0. The snapshot, Rust assertions and shim were not edited.
- Clean clone of the committed candidate `d184884` (`git clone --no-local`, `spikes/.upstream` absent, `GENTLE_REMOTE_ORCA_DIR` unset): mobile `pnpm install --frozen-lockfile` exit 0, `pnpm typecheck` exit 0; `prepare-orca.sh` exit 0; `cargo test -p gentle-remote-interop-host --test interop -- --ignored --nocapture` exit 0 with all four PASS lines (pair, encrypted messages both ways, signed revoke, legacy handshake rejected); `node scripts/vendor/orca.mjs verify` exit 0. T29 and T30 done.

### L9

Owner inputs (2026-12-06): server OS: "Ubuntu 24.04 LTS (Recommended)"; domain: "Yes, I have a domain".

T3 (S8, S16, S17) delivered the Ubuntu deployment bundle and [runbook](../../deploy/relay/README.md). Bash syntax and the read-only check passed; ShellCheck was unavailable. Temp-root regressions cover interrupted and first-install rollback and symlink-safe config rendering. Public TLS/WSS, issuer authorization and exposed ports are verified on the owner's VPS in T4, not by these local checks.

### L10

Owner decisions (2026-12-06, T3b):
- "Docker behind Traefik, plus keep #52 (Recommended)".
- "Merge #52 as the 'own server' option for other people, and add a Docker Compose setup that joins your coolify network: Traefik gives the certificate, no ports published, firewall untouched. Your VPS uses the Docker one."
- Domain instruction (owner hostname omitted): "but dont hardcode the url in the repo, the idea is that whoever is going to deploy this, they can set the relay url they want".

T3b is partly done. The placeholder settings template is checked against the Compose variable set, and the offline script checks pass. Offline regressions also cover private release state, rollback without DNS, single-build activation, compose-only upgrades, and fixed issuer binding. Docker was unavailable locally at this stage; the real-host checks followed in [L11](#l11).

### L11

T3b/T4 (2026-12-06; S8, S16, S17): the agent ran the deployment over owner-authorized SSH on the owner's VPS, a shared Coolify host (Ubuntu 24.04.5, Docker 29.8.2, Compose 5.6.0). Traefik v3.6 owns 80/443, with `http`/`https` entrypoints and the `letsencrypt` HTTP-01 resolver. DNS goes through the Cloudflare proxy. The private settings file was outside the checkout (directory `0700`, file `0600`), set `DNS_PROXIED=true`, and used a server-generated assignment key that was never displayed.

- **First deploy (`19aa307`):** Compose rendered and both real images built (about 3 min 22 s). The checkout was cloned with `umask 077`; Docker `COPY` preserved entrypoint mode `0600`. The non-root issuer got "Permission denied" and stayed unhealthy; the relay never started. The documented rollback ran once, stopped the services, retained volumes, and printed "PASS: no new wildcard TCP or UDP listeners". PR #54 fixed the mode with `COPY --chmod=0555`; `verify-issuer-image.sh` was GREEN on the VPS as UID 10001 and RED with the old Dockerfile.
- **Second deploy (`2229451`):** exit 0 in 39 s with cached images. Both containers were healthy and `up --wait` passed. Output included "PASS: public health/readiness and authenticated internal issuer JWKS" and "PASS: no new wildcard TCP or UDP listeners". The first readiness probes received a Cloudflare 526 (invalid origin certificate) while Traefik obtained the Let's Encrypt certificate; they passed within the readiness deadline.
- **Outside checks (operator Mac):** `/health` returned 200 with `{"ok":true,...}`; `/ready` returned 200 with `{"ok":true}`. `/jwks.json`, `/.well-known/jwks.json` and `/` returned 503 "no available server"; JWKS stayed internal. HTTP redirected to HTTPS with 301. The Cloudflare edge certificate was issued by Let's Encrypt; the Let's Encrypt origin certificate had the owner's relay hostname as its subject and was valid until 2027-03-06. Unauthenticated `POST /v1/assign` returned 401; an unauthenticated WebSocket upgrade to `/v1/host/control` returned 404.
- **Authenticated WSS verifier: PASS.** A fresh throwaway host key was used and a token minted inside the issuer container was streamed over SSH stdin, never printed. `assign` returned HTTP 200 with `cellUrl` equal to the origin. `connectControl` verified the challenge transcript and received `host-hello-ack`. The scratch verifier and key were deleted.
- **Exposure:** neither the relay nor the issuer published ports. The host's public listeners were 22, 80, 443 and 6001. Port 6001 was already published by Coolify's realtime service on `0.0.0.0` and `[::]`; Docker bypasses UFW for that published port. This was not caused by the relay deployment. No changes were made to Coolify or the firewall.

### L12

Owner decision (2026-12-06): "Fix these 3, then record any later ones (Recommended)". Any further review findings on this throwaway probe will be listed as known limits.

T19 (S2, S12): [throwaway Samsung key probe](../../spikes/06-samsung-keys/README.md) built with the installed platform-35 SDK tools. On the headless `gentle-mobile-api34` AVD, the opt-in rerun `bash spikes/06-samsung-keys/run.sh --allow-emulator` exited 0, emitted one schema-checked JSON record and uninstalled the probe. Ed25519 generated a non-exportable API key and signed at the software level; AES-256-GCM completed a software-backed round trip; P-256 generated and signed at the software level, with per-use auth not demonstrated and a three-certificate test chain. Emulator and adb shutdown succeeded. No new SDK packages or production changes. This validates the harness only; T5, T20 and Q5 remain open pending the attended Samsung run.

Final fix-round verification: the stubbed runner and JVM tests passed. The headless emulator attempt stopped at install confirmation and produced no JSON; emulator and adb shutdown succeeded. A subsequent fixture confirmed that an exact `Success` line need not be last. That parser correction passed the stubbed suite and was then rerun end to end on the headless `gentle-mobile-api34` AVD with `run.sh --allow-emulator` at `551a250`: exit 0, one redacted JSON record with `supported` status for Ed25519, AES-256-GCM and P-256 (software level, as expected on an emulator), probe uninstalled, emulator and adb shut down.

Known limits (per the owner decision above; validator of `review-06a99680e42e990b` found no regression): the P-256 fallback behaviour (keep the generating backend's measurements, mark the aggregate `failed`) is implemented and its two helper decisions are JVM-tested, but there is no record-level test of the merged P-256 JSON for the StrongBox-indeterminate plus fallback-unsupported-signing combination; it can only be exercised on hardware with that failure pattern.

Slice boundary: T19 exceeded the ~400-authored-line batch target (about 612 lines across six commits at `68014d6`) because of review-driven hardening of the throwaway runner; no production scope was added.

### L13

T5/T20 (2026-12-06; S1, S2, S7, S12): the owner performed the phone steps and the agent ran the Mac commands.

- **Phone:** Samsung SM-A226BR (Galaxy A22 5G), Android 13 (API 33), not the “Samsung Galaxy, Android 14 or later” reported in L1. Security patch: 2023-06-01. Hardware Keystore feature version 4 (Keymaster 4, not KeyMint); no StrongBox.
- **USB:** The Mac initially did not see the phone through the Dell D6000 dock and cable. A direct connection fixed detection. The owner authorized USB debugging with **Always allow** unticked.
- **T5 — done:** The first dev-client rebuild failed with PKIX errors: this Mac's Zscaler TLS interception made the JDK reject Gradle downloads. The owner turned Zscaler off, and the rebuild succeeded (APK: 63,929,558 bytes). The agent installed it for foreground Android user 0 and launched the dev client through Metro with `adb reverse`. Logcat showed `Gentle Mobile self-check PASS`.
- **T20 — done:** The first probe install failed with `INSTALL_FAILED_OLDER_SDK` (requires 34, current 33). This branch lowered the probe's min SDK from 34 to 33; target SDK stays 34. API 33 provides everything this probe uses, including Keystore Ed25519 on this phone, `KeyInfo.getSecurityLevel` (API 31) and `KeyStoreException.getNumericErrorCode` (API 33). `run.sh` exited 0, emitted one redacted JSON record and uninstalled the probe:

```json
{"model":"SM-A226BR","android":"13","securityPatch":"2023-06-01","strongBoxFeature":false,"hardwareKeystoreVersion":4,"ed25519":{"status":"supported","generated":true,"level":"software","nonExportable":true,"signs":true},"aes256Gcm":{"status":"supported","level":"tee","roundTrip":true},"p256":{"status":"supported","generated":true,"level":"tee","nonExportable":true,"signs":true,"perUseAuth":true,"attestation":{"chainLength":4,"rootSubject":"2.5.4.5=#131066393230303965383533623662303435"}}}
```

Ed25519 was available only in software; AES-256-GCM and P-256 were TEE-backed. The probe demonstrated per-use authentication support, not a post-authentication signature. The four-certificate attestation chain ended at a certificate whose subject matches the expected Google hardware attestation root: it decodes to `serialNumber=f92009e853b6b045` (a CA serial, not a device identifier). Only the subject was recorded; the root's public key was not compared with the pinned Google root, so the trust anchor is not verified by this probe (production attestation verification is EPIC-3's `crates/attestation`). This probe did not perform production attestation validation.

**Q5 owner decision:** "P-256 in hardware on every phone (Recommended)".

Option description: "Same protection on all phones: the key never leaves the secure hardware. Costs an ADR-0020 change (P-256 device proof), our own proof code instead of Orca's, and host changes: ~1–2 extra days (estimate). Your current phone can be used for testing."

The owner added: "I can switch to a modern device if need it". A newer device such as a Pixel 8 or Galaxy S23 or later would allow StrongBox testing; this run establishes TEE capability on the Samsung, not StrongBox. T32–T34 track the new work. The ~1–2 day addition is proposed only, pending re-measurement per [L3](#l3).

### L14

T32 (S2, S12): [ADR-0020 Amendment 1](../../docs/adr/0020-device-authentication-and-revocation.md#amendment-1-2026-12-07-epic-4-q5-p-256-connection-device-proof) is drafted (Proposed), awaiting owner decision. The draft preserves the Q5 hardware P-256 decision and recommends no unlock-only restriction, phone-side low-S normalisation with host high-S rejection, and separate host-verified connection-key attestation at pairing. These three choices are not owner decisions. T33 and T34 remain pending owner review; no implementation or estimate baseline changed.

### L15

T32 owner decisions (2026-12-07; S2, S12):

- **Locked phone:** "Yes, reconnect while locked (Recommended)".
- **Signature form:** "Phone normalizes, Mac accepts only low-S (Recommended)".
- **Key attestation:** "Yes, verify attestation at pairing (Recommended)".

[ADR-0020 Amendment 1](../../docs/adr/0020-device-authentication-and-revocation.md#amendment-1-2026-12-07-epic-4-q5-p-256-connection-device-proof) is accepted, effective at merge. T33 includes the host registration and attestation changes; T34 includes the phone challenge exchange and low-S normalization. No implementation or estimate baseline changed.

### L16

T33b (S2, S12): Added a separate pairing-bound connection challenge, connection-key attestation policy, and exact proof-SPKI binding. Approval-key registration retains its existing policy and challenge window.

T23 uses the release-guarded `test-support` connection-key attestation bypass so the Node stand-in need not generate Android attestation chains; Rust synthetic-chain tests exercise the production path.

### L17

T21 (S2, S10, S14): Added the local Android Keystore lifecycle and a debug-only self-check for separate connection and approval keys. API 31 is the minimum so the module can identify TEE and StrongBox explicitly; software and unknown levels are refused. Signing and attestation remain in T22, T23 and T34.

**Acceptance contract (Astra second opinion, owner-requested, 2026-12-07)**

| Image evidence | Required outcome |
|---|---|
| Either adb read fails; `sdk` is not an integer; or a non-empty `sdk_full` is malformed (not `MAJOR.MINOR`) or its major differs from `sdk` | FAIL before the self-check |
| Empty `sdk_full`, major < 36 | expect `false/null` |
| Empty `sdk_full`, major = 36 | exit non-zero for that AVD with "unverifiable: cannot distinguish 36.0 from 36.1"; no PASS |
| Empty `sdk_full`, major > 36 | expect `true/false` |
| Valid, matching `MAJOR.MINOR` | below 36.1: `false/null`; at or above 36.1: `true/false` |

Report unknown minors as unknown. Use the first approval message only for readiness, verify the launch PID is alive, then force-stop before taking checked final self-check and crash snapshots for that PID and launch window. Accept exactly these four messages in order (no extras):

```
connection: ERR_SOFTWARE_ONLY
connection-policy: readable=<r> unlockedDeviceRequired=<u> api=<sdk>
connection-policy: PASS(policy-probe)
approval: ERR_NO_SECURE_LOCK
```

Ordinary generation and deletion must refuse the reserved probe alias prefix; reads remain available for the cleanup assertion.

Verification (2026-12-07, run by the orchestrator; the writer did not build because install and prebuild write ignored outputs): `pnpm install --frozen-lockfile`, `npx expo prebuild --platform android --clean` and `./gradlew assembleDebug -PreactNativeArchitectures=arm64-v8a` succeeded with clean Gradle downloads (APK 92,363,183 bytes). On the headless `gentle-mobile-api34` emulator, with no lock screen: `approval: ERR_NO_SECURE_LOCK`, `connection: ERR_SOFTWARE_ONLY`; with a temporary test PIN (removed afterwards): `approval: ERR_SOFTWARE_ONLY`, `connection: ERR_SOFTWARE_ONLY`, the correct refusals on an emulator without secure hardware. On the owner's Galaxy A22 (SM-A226BR, Android 13, USB, foreground user, no prompt): `Gentle Mobile self-check PASS`, `GentleKeystore self-check approval: PASS (tee)`, `GentleKeystore self-check connection: PASS (tee)`; the test keys were deleted by the self-check. T21 done.

Review advisories (`review-fd560f620133fef5`): the self-check now asserts each generated key's policy via `KeyInfo` (approval: authentication required per use with biometric-strong or device credential; connection: no authentication; `unlockedDeviceRequired` is not readable before API 36.1 and is reported as unknown, not as verified) and uses fixed debug-only aliases, deleting stale entries before each serial run. Re-verified after rebuild: emulator unchanged (`connection: ERR_SOFTWARE_ONLY`; `approval: ERR_NO_SECURE_LOCK`, then `ERR_SOFTWARE_ONLY` with a temporary PIN); Galaxy A22 `connection: PASS (tee)` and `approval: PASS (tee)` with the policy assertions passing.

Further advisories (`review-bd4e9693f6257ee1`, `review-fec93c59390f1f92`, `review-2db1414d9cf7c4ae`): approval keys must not be invalidated by biometric enrollment; the public key must be a 91-byte uncompressed P-256 DER SPKI; the unlock-flag expectation is selected by platform version (API 35 and lower unreadable, API 37 and higher readable, API 36 per the module, which reads `SDK_INT_FULL` defensively so 36.0 cannot throw). Owner decision on the last advisory (2026-12-07): "Download the Android 16 emulators and test now". A debuggable-only `debugPolicyProbe` reads the policy of a throwaway key on software-only emulators (it never relaxes `generate`). Results: API 34 `readable=false unlockedDeviceRequired=null`, API 36.0 (`sdk_full 36.0`) `readable=false unlockedDeviceRequired=null` with no crash, API 36.1 (`sdk_full 36.1`) `readable=true unlockedDeviceRequired=false`, each `PASS(policy-probe)`, with `connection: ERR_SOFTWARE_ONLY` and `approval: ERR_NO_SECURE_LOCK` unchanged. Mutations on the A22 (each reverted) produced `FAIL(policy)` for an enrollment-invalidation expectation and for a forced-readable expectation, and a wrong SPKI prefix failed both profiles. Advisory of `review-23114c69d551c5dc`: `apps/gentle-mobile/scripts/verify-keystore-policy.sh` asserts the logged pair against each image's own `ro.build.version.sdk_full`: PASS on API 34 (34.0), 36.0 and 36.1; with the module forced to report the flag unreadable, the in-app probe still said PASS but the script FAILED on 36.1 (exit 1), the regression it exists to catch (mutation reverted and rebuilt). Slice boundary: about 500 authored lines across the review rounds, over the ~400-line target.

### L18

Owner decision (2026-12-07):

> Q: T21 has had ~9 approved review rounds, each with 2-3 new smaller notes about the debug self-check and verifier; how to continue? A: "Fix these 3, then open the PR (Recommended)". Further native-review advisories on the self-check or verifier are recorded as known limits in the task file and PR; Codex findings are all fixed.

Slice boundary: the branch is about 1,040 lines (21 commits), over the ~400-line slice, because of review-driven hardening of the self-check and verifier. It ships as one PR (#61) because every commit tightens the same module and its proof; splitting now would only re-review the same files.

Known limits (native review `review-6e5454cc5588a975`, approved, recorded under this decision instead of fixed):
- **Unbounded first inventory.** `verify-keystore-policy.sh` runs the initial `adb devices` inventory without a deadline. A stalled adb server hangs the verifier (and its Metro) instead of failing. Developer tooling only; interrupt and restart adb.
- **Lost marker after a failed native rollback.** When the ordinary `generate` creates an entry, then fails and its own rollback deletion also throws, the self-check reports a failure but clears the pending marker. That debug-only key under the `gentle-ordinary-check-` prefix then needs manual removal (reinstalling the app clears it). Duplicate refusals still never delete another caller's key.

### L19

T34 implementation (S1, S2, S7, S12): added hardware-only attested connection-key generation, profile-gated signing and an ADR-0020 proof adapter using noble's strict DER and low-S helpers. Approval policy and the Orca pin are unchanged. The debug check compares the native attestation leaf SPKI, verifies the proof locally and deletes the key; its public values can be checked with the Rust example documented in the app README. Node vectors and typecheck passed; the host example accepted the reference proof and refused a tampered signature. The standalone self-check covers local attested key generation and signing, not live pairing or relay reconnect. Those integration checks are tracked in T6 and T14 per [L20](#l20).

T34 locked-sign probe: the new opt-in debug probe generates an attested connection key, waits for Android to report the device locked, signs the fixed transcript hash using the production connection signer, and deletes the key. Capture `GentleKeystoreLocked` over USB while the A22 stays locked. The release refusal now expects x5.

Verification (2026-12-07, run by the orchestrator; the owner approved the locked run with "Yes, run it now" after a step table):
- `pnpm test` (28/28 Node, 26/26 verifier fixtures) and typecheck pass; the debug variant builds; the non-debuggable build prints `non-debuggable: ERR_UNSUPPORTED x5`.
- Emulators API 34, 36.0 and 36.1 PASS with the unchanged four-line contract (no proof line).
- Galaxy A22, unlocked: `connection: PASS (tee)`, the `connection-proof:` line and `approval: PASS (tee)`; the Rust example `verify_device_proof_p256` (the host's own verifier) prints `VERIFIED` for the A22 proof and rejects a tampered one.
- Galaxy A22, locked: after a side-key press over adb, `dumpsys window` showed `isKeyguardShowing=true`; the probe logged `locked-sign: locked=true` and the host verifier printed `VERIFIED` (the signature was already low-S; normalisation is covered by the Node vectors). The test key was deleted. This proves locked signing, not an actual relay reconnect.
- After the review correction (native signer builds the Amendment 1 message from a 32-byte hash; probe clears its stale key; app emits the normalised proof), rerun with the owner's approval ("Yes, run it now"): unlocked A22 proof `VERIFIED` by the host verifier (the native message is byte-identical to the host's); locked A22 `isKeyguardShowing=true` before and after, `locked-sign: locked=true`, app `locked-proof: locked=true ... verified=true`, host `VERIFIED`; emulators API 34, 36.0, 36.1 PASS; non-debuggable `ERR_UNSUPPORTED x5`. **T34 phone-side scope done.**

### L20

Owner decision (2026-12-07):

> Q: T34 is proven on the phone side (hardware signing, locked and unlocked, accepted by the host verifier) but its text also includes the real pairing challenge, sending the attestation chain with the proof, and a real locked reconnect, which need pairing and reconnect that don't exist yet. How should the plan record that? A: "Move those 3 checks to the later tasks (Recommended)". Mark T34 done for the phone side; add the real-challenge and send-the-chain checks to T6/T22 (pairing) and the real locked reconnect to T14; estimates unchanged.

The attended Galaxy A22 acceptance remains open until the app pairing client exists: generate the connection key with the real host challenge, submit its attestation and proof, and observe host admission. Pinned-relay stand-in evidence does not close this acceptance.

### L21

Owner decisions (2026-12-07):

> "Where should the `gentle-remote` command live?": "New crate crates/host (Recommended)".
>
> "How should `gentle-remote pair` show the pairing code?": "Terminal QR via `qrcode` crate (Recommended)".
>
> "How long should a pairing invite stay valid? It is single-use either way.": "5 minutes, capped by relay (Recommended)".
>
> "T6 was planned as about 400 lines (0.75–1 day). Mapping shows about 1,200 lines in 3 PRs, plus an A22 pairing run (about 2–3 days). How should the plan record that?": "Record as a proposal only (Recommended)".

**PROPOSAL** — three T6 slices; the official estimates are unchanged:

- **S1 (this PR):** CLI, outbound relay, terminal QR, invite.
- **S2 (implemented in this slice):** The CLI consumes the encrypted invite on the E2EE transcript, serves only pending `host.info` and the two attestation exchanges through `Registrar`, then exits with the device still pending in memory. No consent or registry write. A Rust stand-in phone runs both live challenge exchanges against the same host pairing path over the pinned Orca relay, with synthetic roots in test code only. The envelope is provisional; T6 remains pending for S3 and the attended A22 evidence.
- **S3 (host done):** verified startup, local consent and passphrase, a signed deny-by-default GRRG v2 commit, and a provisional encrypted activation reply. Pinned relay tests cover success, refusal, EOF/interrupt prompt outcomes, peer loss and bad passphrase. The attended A22 run remains open under L20/T22.

### L22

Owner decision (2026-12-07; [ADR-0022](../../docs/adr/0022-reuse-gentle-shell-remote.md)):

> "remember that our north start was to provide native mobile experience without any tunnel dependency, so users can selfhost the relay and own the connections".
>
> "How should Gentle Remote use Alan's new remote work, keeping our north star (native app, no tunnels, self-hosted relay, you own the connections)?": "Keep our path, reuse his pieces (Recommended)".

T35–T37 estimates are PROPOSED only. The official figures remain unchanged per [L3](#l3).

### L23

Owner direction and demo milestone (2026-12-07):

> "lets finish this so we can join forces with Alan with  working product that we can nvely integrate inside the ecosystem, is better to demo something finished that mid flight"
>
> Question: Agreed: a finished demo beats something mid-flight. What should "finished" mean for the demo to Alan? Answer: "Live view + reply + approve (Recommended)".

The demo milestone: on the owner's Galaxy A22, over cellular through the owner's self-hosted relay, with no tunnel:
- pair by QR, confirmed on the Mac with the passphrase;
- watch the live Gentle Shell session;
- reconnect while locked;
- type a reply;
- approve a tool call with the fingerprint (the per-use approval key).

The native screens follow the Gentle Shell Desktop PWA flows (T35). The scope is EPIC-4 plus the core reply and approval paths from the later epics; it is a planning target, and the official estimates are unchanged ([L3](#l3)).

### L24

Owner requirement (2026-12-08): "pair cant break because of zscaler or any other proxy tool" ("we need to find a way to coexist").

Cause: on the owner's Mac, Zscaler re-signs TLS for the relay domain and its root sits in the macOS keychain, so browsers work. The relay crate verified against a built-in Mozilla list (`webpki-roots`), which ignores the OS keychain, so `gentle-remote pair` failed behind TLS inspection.

Decision: every relay TLS connection (WSS control and data legs; reqwest HTTPS already did) verifies with the operating system trust store through `rustls-platform-verifier`, via one shared client configuration in `crates/relay/src/tls.rs`. Verification stays on and nothing is pinned. Tests: a private CA is accepted when the verifier trusts it; an untrusted CA is rejected.

Pending follow-ups (not done here):
- Explicit proxy support (`HTTPS_PROXY` with HTTP CONNECT) for networks that require a proxy rather than transparently inspect.
- An Android network-security-config option for managed phones with user-installed CAs.

### L25

Owner review cap for `gentle-remote init` (2026-12-08), asked after three review rounds that each produced new, smaller notes: "Fix round 3 and have 3 more rounds to avoid missing bugs, if the findings are low or not substancial then we move forward".

Outcome: round 3 was fixed (`5bfc8f2`). The next review (`review-c2885700cad11d89`, first of the three allowed extra rounds) approved with two SUGGESTION-level, test-only notes, so per the cap the PR moves forward and they are recorded here as known limits:
- The lock-creation-failure test relies on a 255-byte `NAME_MAX` (true on Linux and macOS) rather than a seam.
- The unwritable-identity-directory test returns early, as a silent pass, when run as root.

Round 5 (PR #75) was approved with low findings; under the cap these are known limits:
- The cleanup message does not mention the permanent registry lock file.
- A lock-creation failure surfaces as the generic registry message.
- One hook test checks the mode of a lock the test created itself.
- The rustix dependency concern from the same round was refuted.

Slice boundary: `init` landed as one PR of about 1,070 authored lines (4 commits, three review rounds), over the ~400-line target. It was kept whole because the cleanup and interrupt fixes all touch the same create-and-roll-back path; the record lives here and in the PR.

### L26

First real pairing (2026-12-08): a Galaxy A22 5G (SM-A226BR, Android 13, Keymaster 4 TEE) paired with `gentle-remote` built from main at `7d1d552`, over the self-hosted relay. The phone was on Wi-Fi; the spare phone has no SIM, so the cellular check is deferred to the demo.

Sequence: `gentle-remote init` (host ID printed, registry head 1); an issuer-minted routing token (TTL at most 600 s, capped by the issuer); `gentle-remote pair`; the pairing code entered on the phone's debug screen (no QR scanner until slice A3). The phone showed `admitted`, then `awaiting host confirmation (fingerprint …)`. The host showed `Pair <label> (unverified label)? Approval key: <fingerprint> (TEE)`; the operator compared fingerprints, typed `yes`, then the passphrase. The host printed `Committed registry head: 2 <digest>` and `Activation sent.`; the phone showed `activated (head 2, digest <first 8>)`, matching the host digest.

This closes the L20 items moved to T6/T22: the live connection challenge and the attestation chain verified by the host on a real device. The locked relay reconnect remains with T14.

Blockers hit, in order:
- **Gradle PKIX failures** behind a TLS-inspecting proxy for the React Native Maven repository. Local fix: a truststore (JDK cacerts plus the proxy's intermediate root) inside the ignored `android/.gradle-user`, set with `systemProp.javax.net.ssl.trustStore` in `android/.gradle-user/gradle.properties`. A stale generated `android/` also needed `npx expo prebuild --platform android` again to apply the minSdk 31 plugin.
- **Proxy category block of the relay domain:** `pair` reported "relay control connection failed". The proxy answered with a 403 caution page (category "Miscellaneous or Unknown"); accepting the caution in a browser does not help command-line clients. Workaround: the operator disabled the proxy for the run. Proper fixes: have the relay domain categorized or allowlisted, or run the host on an unmanaged machine. This extends L24: OS-trust TLS works, but a policy block is separate. Follow-up: `pair` should say "a proxy blocked the relay" when it receives an HTML or 403 proxy page.
- **Entering the code over adb:** one `adb shell input text` of the 618-character code garbled it ("Invalid or expired mobile relay pairing code"). Typing it in chunks of 100 characters works. Verify the masked field length (3 bytes per character in the uiautomator dump).
- **Unlocked bootloader:** the host refused with `attestation key policy rejected: device boot is not verified and locked` (PR #76 now names the rule). The phone was `verifiedbootstate=orange` with flash unlocked. The owner relocked it from Download mode, which wipes the phone; it then booted green. The Knox warranty bit stays set and the attestation rule does not depend on it. There is no override.
- **No screen lock after the wipe:** the approval-key self-check showed `ERR_NO_SECURE_LOCK` until a PIN was set.
- **No Wi-Fi after the wipe:** the phone reported "Pairing connection failed".

### L27

A3 is split. **A3a** (this batch): the debug pairing screen scans the host QR with `expo-camera` (QR only, no microphone) and prefills the code from a `gentle-remote://pair` or `orca://pair` deep link; neither ever connects automatically, the user taps CONNECT. **A3b** (head pinning and reconciling `unconfirmed` keys against `host.info` with `include_head`) waits for a post-pairing host session (T8+).

Phone check (2026-12-08, A22, Wi-Fi, self-hosted relay): the operator ran `gentle-remote pair`, tapped Scan QR on the phone and pointed it at the host's QR on screen. The code field filled, CONNECT reached `awaiting host confirmation`, and the operator confirmed, so the phone activated again (`activated (head 3, digest …)`). No pairing link or code appeared in the app log. Follow-up: the registry now holds two entries for the same A22 (heads 2 and 3); remove the older one once a revoke command exists.

### L28

Owner decisions for the live-session demo path (2026-12-08), asked after pairing by QR passed (L27):
- Command name: "gentle-remote serve (Recommended)".
- Run mode: "Foreground in a terminal (Recommended)". A background service comes later.
- Reply and approve: "Add them to this epic, signed (Recommended)". New tasks T39 and T41; replies and approvals are signed by the biometric approval key, as PROTOCOL.md specifies, and the host verifies them before anything reaches Gentle Shell. This supersedes the read-only wording of the slice for these two flows only.
- Approval hook: "A local Gentle Shell branch (Recommended)". Task T40; never pushed without owner approval, then proposed to Alan.

Sequencing: T38 (`serve` slice 1) goes first. `host.info` is exempt from the allowlist (S13), so it does not wait for T18/T7. Then T10/T11, T13/T14, T23, T39, T40 and T41. Still open: the canonical workspace ID (Q6, blocks T18), the UI scope (T35), and whether `revoke` is needed before the demo (the registry holds two A22 entries, L27).

### L29

Owner answers (2026-12-08) to the open questions after L28:
- Workspaces: "1-workspace? I thought we were going to display all gentle-shell active sessions, so the user select which one to work on". Choice: "All sessions on this Mac (Recommended)". A paired, activated phone lists every live Gentle Shell session on this Mac; there is no allow step. T7 and T18 are dropped; ADR-0024 records the change to ADR-0010. Replies and approvals stay signed (T39, T41), and `revoke` (T42) removes a phone.
- UI: "2-PRD ready design using Alan work as baseline, but adding the feature with native android functionalities, beautiful and clean ui, like orca and t3 code". New task T43: production-ready design directions, reviewed by the owner before T12/T13 build them. Inspiration only; Gentle Mobile carries no Orca UI.
- Revoke: "3-lets add the command, it doesnt hurt". New task T42.
- Video: "4-you have access to Maestro, so you can record a video how the app works, so I can send to Alan before the meeting". Choice: "Only the full demo, once it's ready". New task T44.

T38 slice boundary: T38 is split into T38a (the `serve` core: gate, live registry, reload, `host.info`, in-memory E2EE tests) and T38b (the command, relay control loop, token provider, runbook, pinned tests). T38a came to about 1,480 authored lines with two review rounds (`review-fd42ec5b93cd6a0e`, 11 advisories; `review-1c5cdeda5d903cc1`, 7 advisories; all fixed), mostly tests, over the ~400 target. It stays one batch because its revocation-closure and fail-closed tests must ship with the gate wiring. Known limit: a frame enqueued just before a reload can still be transmitted after it; nothing is enqueued for a removed device afterwards.

### L30

T43 design decisions (owner, 2026-12-08), on the mobile UI design in `design/gentle-mobile-ui/`. The baseline is Gentle Shell Desktop's PWA by Alan / Gentleman Programming (T35, pinned at `99602367`); no Orca UI is used. T12 and T13 build from `design/gentle-mobile-ui/03-mix.html` (01-dusk and 02-paper are the alternatives it was mixed from).

Direction and behavior:
- "Mix: Dusk colours, Paper density (Recommended)": Dusk's plum and petal-pink brand colours and accent, with Paper's flatter, denser ruled list, status rail and squarer controls.
- "Follow the phone's setting (Recommended)": the theme follows Android's dark or light setting. Both themes must be complete.
- "Last-known list, no conversation (Recommended)": when the Mac is unreachable, show the last-known session names, folders, state and time, clearly marked "last known". No transcript content is kept on the phone.
- "After the demo (Recommended)": no Stop or steer control in this round.

Remaining questions:
- "Show it, disabled, with \"coming soon\"": the empty session list shows a disabled "New session" button with a "coming soon" note.
- "Short warning + what to do (Recommended)": the trust-list-changed screen (6e) reads "Your Mac's trust list changed unexpectedly. Stop using this connection and check your Mac." The phone disconnects, and a "Re-pair after checking" button is shown.
- "Open the approval sheet directly (Recommended)": the notification tap opens the approval sheet for that session, after unlock if needed. Approval still needs the fingerprint. The notification still shows no command.
- "Gentle Remote (Recommended)": the app name on the phone is "Gentle Remote". Update visible app-name text in 03-mix only, and leave 01 and 02 as they are.

The last-known list (names, folders, state, time; no transcript) is kept between launches; see [L31](#l31).

### L31

Owner answers (2026-12-08) after the T43 design review:
- Icon: "use the same icon as gentle-shell-gpui the official gentle flower". The pixel rose (`packaging/icons/icon.svg`, `icon-512.png` in gentle-shell-gpui at `99602367`) is Alan Buscaglia's trademark; Gentle Shell's TRADEMARKS.md requires his prior written permission to use it as another app's primary branding (MIT covers the code, not the logo). Choice: "Demo build now, ask Alan in writing (Recommended)". The rose is used only in the private demo build, marked "pending Alan's OK"; nothing is published or released with it until Alan agrees in writing. The owner sends the request.
- Last-known list: the owner asked whether clearing it when Android closes the app would defeat notifications and updates. It would not (notifications carry no content; a tap reconnects and fetches fresh data), so the default stands: the list is kept between launches, with no transcript.
- Alerts when the app is closed: "Self-hosted push on your VPS (Recommended)". The host sends a content-free wake ping through a self-hosted push server (ntfy or UnifiedPush); no Google, no content. T37 moves into the demo path, before T44.

### L32

T38b findings and owner decision (2026-12-08):
- `serve` is built and passes through the real relay (pinned tests: a stand-in phone reconnects and gets `host.info`, an unknown device is refused, revocation closes the connection, serve recovers after the relay restarts, a silent peer does not delay another phone, a full host says so). Review `review-66e47e50926cfcaf` approved it with 6 advisories, all fixed (concurrent attaches through a new relay `DataAttacher`, exit on a stalled stdout, proxy-block text on assign, once-per-streak attach and host-full lines, unix-only pinned file).
- Gap: `pair` installs no relay resume credential, so a real phone cannot reconnect through the relay yet. New task T45; it is on the demo path.
- Relay passes: the issuer caps tokens at 600 s, and `serve` re-reads the token file on every refresh; the runbook shows an SSH mint loop for the demo. Owner choice for the long term: "Mac fetches its own passes from the VPS (Recommended)". New task T46.
- Slice boundary: T38b came to about 1,950 authored lines over two review rounds (`review-66e47e50926cfcaf`, 6 advisories; `review-82e754abfd1fb961`, 5 advisories; all fixed): the command, control loop, token provider, runbook, a relay API addition (`DataAttacher`, `AssignProxyBlock`) and about 750 lines of pinned, CLI and fake-session tests. Over the ~400 target; kept together because the tests prove the loop end to end. The pinned relay suite cannot run in CI (no relay-it job), so non-ignored fake-session tests cover `drive()`.

### L33

T45 result (2026-12-08): at activation `pair` mints a 32-byte resume token, installs its SHA-256 at the relay with `device-credential-install` (authenticated-direct, because a relay-basis install is only valid inside the invite lease and local confirmation plus the passphrase can outlast it), and seals the token into the activation result as the provisional `resume_token`. The phone keeps it in `expo-secure-store` (Keystore-wrapped, readable while locked, as T14 needs), never in the AsyncStorage marker. If the install fails, the registry stays committed and both sides say the reconnect credential is missing; the fix is to pair again.

Follow-ups:
- Relay revocation is wired (review follow-up R1-001): `pair` records the relay device ID per phone in the sidecar `<registry>.relay-devices` (0600, atomic, keyed by approval-key fingerprint; the signed registry is unchanged), and `serve` sends `device-revoke` for any entry whose phone is not in the verified registry, at start and after each reload, then drops the entry. Failures are static lines retried at the next check and never block the gate. T42 (`revoke`) needs nothing more for this: removing the device from the registry is enough. Known limits after re-review: the sidecar race is fixed (both writers load-modify-store under an exclusive `flock` on the never-removed `<sidecar>.lock`, waiting at most 3 s; `pair` reports `device record could not be saved`, `serve` retries). A revoke the relay refuses or leaves unanswered backs off per entry (2 s doubling to 5 min) and its failure line repeats hourly; the relay's `device-revoke` is idempotent and answers `device-revoked` even for an unknown device, so that answer is the only terminal state and no refusal code is treated as done. After a timeout or lost control the device record is kept (the relay may hold the credential); only an explicit refusal removes it. A directory-sync failure after the rename is `written but not durable`, not unsaved. Commands taken off the control queue are held until fully sent, so a cancelled poll resends them (at least once; the mid-send cancel itself is not testable, only the resend from the slot). The sidecar I/O in `pair` runs on the blocking pool; in `serve` it runs inline (a few hundred bytes, plus the bounded lock wait). The lock is Unix-only, like the commands.
- Install failures now keep their cause (`timed out`, `relay refused[: code]`, `relay control closed`, `no relay device`, `device record could not be saved`); `install_resume_credential` keeps unrelated control frames for the next `next_event`.
- The relay credential expires after 30 days unless the host sends `device-resume-confirm` on a resume connection; `serve` does not yet, so T14 and `serve` take this.
- Pair then reconnect then `host.info` is proven in two pinned tests (`pinned.rs`: the pair token is accepted by the relay as a resume credential; `serve_pinned.rs`: a credential installed through the same call reaches `host.info`), not one chained test.

Slice boundary: T45 came to about 1,900 authored lines over two review rounds (`review-e976be720c2da345`, 6 advisories; `review-2a2778df8e2f1cad`, 7 advisories; all fixed), over the ~400 target. It grew because relay-side revocation (the host sidecar of relay device IDs, `device-revoke`, startup reconcile, locking and backoff) was pulled in from T42: without it this slice would have added a 30-day relay credential that a removed phone keeps. A mutation that disables the revoke fails both pinned revocation tests.

### L34

T42 result (2026-12-08): `gentle-remote revoke --list` shows each paired phone (fingerprint, security level, unverified label) with no passphrase; `revoke <fingerprint-prefix|label>` confirms with `yes` and the passphrase and commits one signed removal. A running `serve` then closes the connection and revokes the relay credential (T45). Review `review-d420cba080dcd6a8` (8 advisories, all fixed). Slice boundary: about 1,000 authored lines including tests and docs, over the ~400 target; kept as one PR because it is one command. Known limit: the list cannot show which of two entries for the same phone is older; the runbook says to revoke all of them and pair again.

### L35

Owner run (2026-12-09): `gentle-remote revoke` removed both old A22 entries (heads 4 and 5; `--list` then showed none). The A22 was paired again by QR scan through the self-hosted relay (Zscaler off): the phone showed `activated (head 6, …)`, the registry holds one phone, the host's relay-device sidecar holds its entry, and the phone's secure store holds one reconnect credential (checked by key name only, never the value). The owner's disk cleanup had removed the Gradle Zscaler truststore in `android/.gradle-user`; it was recreated. The trust-list confirmation step (design 1d) is not in the app yet (T12).

T10 result: `serve` answers the read-only `session.list` for an activated phone with every live session found in the bridge socket directory, sorted (approval first, then working, idle, recent), through a `SessionSource` seam. Discovery lives in `shell-client` (`discover_sessions`): it reuses `Client::connect`'s socket, secret and peer checks, reads only the hello, and is bounded (64 sessions, 128 sockets, 1 s each, 3 s in all). Gap: the bridge's hello holds only the session ID and the `working` and `question_open` flags, so `title_or_folder`, `cwd_display` and `last_activity_ms` are `null` and `pending_approvals` is 0 or 1. The phone list (T12/T13) needs the bridge to report a title, folder and last activity first. `serve` has `--agent-dir`, defaulting as the bridge does.

T10 review follow-up (`review-840eaa1a686244f5`, 12 advisories): `serve` no longer refuses to start without an agent directory (it says so and `session.list` returns an empty list with `unavailable: true`); sockets are ranked newest first before the cap and probed through a sliding window of 32; the 64-session cut keeps sessions that need approval; the socket directory is printed at start and an unusable directory is reported once per change; the long-path fallback is pinned by one shared vector set in the Rust and bridge tests; the real `BridgeSessions` source is tested end to end.

T10 slice boundary: about 1,540 authored lines over one review round (`review-840eaa1a686244f5`, 12 advisories, all fixed), most of it tests, over the ~400 target; kept together because the discovery bounds, diagnostics and bridge path vectors share one scan API. Follow-up: the bridge hello carries only `sessionId`, `working` and `question_open`, so title, folder and last activity are null until the bridge adds them (needed by T13).

L35 follow-up done: the bridge hello now carries optional `cwd` (`sessionManager.getCwd()`), `title` (`getSessionName()`, omitted when unnamed) and `lastActivityMs` (the bridge's own clock at its last event; the host API has no session timestamp). Strings are single-line and cut to 512 bytes. `gentle-remote-protocol`'s `Hello` has the three fields as optional, and `session.list` fills `title_or_folder` (title, else the folder name), `cwd_display` (`$HOME` shown as `~`) and `last_activity_ms`, sorting by recency within a state. An older bridge hello still maps with nulls.

Session metadata slice boundary: about 640 authored lines over one review round (`review-e2ee353b3a367cfc`, 5 advisories, all fixed), over the ~400 target; kept together because the bridge, the protocol `Hello` and the host mapping change one wire field set. A session with no activity since the bridge started reports no last activity; a `cwd` is sent exactly or not at all.

T11 result: an activated phone sends `session.subscribe {session_id, since?}` and gets `{subscribed, epoch, revision}`, then sealed `session.resync` (snapshot of the two flags), `session.event` (the bridge's redacted `{kind, data}`, ordered by revision within an epoch) and `session.ended` frames; `session.unsubscribe` ends one. A matching `since` replays from the bridge's ring (a gap becomes a resync); an epoch change reopens with a resync. An unknown session, or a socket that fails a check, is `not_found` (a subscription never reveals that a session exists); a fifth subscription is `busy`. Feeds close on unsubscribe, `session.ended`, disconnect, revocation, reload cancellation and replacement; every push goes through the `reply()` cancel-and-lock path. One 256-frame queue per phone: a phone that falls behind gets one fresh-snapshot resync, never an unbounded buffer. A subscribed phone is exempt from the 5-minute idle close; the 10 s write deadline still ends one that stops reading. Tests: 11 in-memory E2EE cases (`tests/serve.rs`), 6 unit and 5 `shell-client` cases, and a pinned relay case with the shared fake feeds. The wire is provisional (`docs/PROTOCOL.md`).

T11 review follow-up (`review-a395aa3cd9f0adb6`, 8 advisories, all fixed): the queue is also bounded in bytes (8 MiB per phone, split into 2 MiB and 64-frame shares per subscription, so a burst on one session resyncs only that session); an event over 1 MiB is sent as `session.event` with `payload: null, truncated: true`; `recv` in the select is documented as cancel safe (it awaits only `data.next()`) and a 50-push / 10-request interleave test pins it; a subscribed phone gets a sealed `keepalive` after 60 s of silence and is closed within about 70 s through the write deadline when it stopped reading; the `Error::EpochChanged` to `Step::Reopen` mapping and the reopen-failure `session.ended` path are tested.

T11 slice boundary: T11 is split into T11a (the `shell-client` additions and the `subscribe.rs` seam, about 600 lines with tests, commits `f9de0cf` and `cbf7c71`) and T11b (the `serve` forwarding, lifecycle, bounds, tests and docs), delivered as one PR. The size follows from keeping the revocation, cancel and backpressure tests with the forwarding code. Known limit: the queue is bounded in frames, not bytes; a bridge event can be up to the 8 MiB line limit, but the bridge's own events are small.

T11 result and slice boundary: `serve` answers `session.subscribe` and `session.unsubscribe` and pushes `session.event`, `session.resync`, `session.ended` and a 60 s `keepalive`; each subscription has its own bounded queue (63 event frames plus one control frame, 2 MiB), a subscription that falls behind reopens once per drain, oversized events (over 1 MiB) are marked truncated, and nothing reaches a cancelled phone. About 2,000 authored lines over T11a (seam) and T11b (forwarding) and three review rounds (`review-a395aa3cd9f0adb6`, 8 advisories; `review-85a87d0fe69c0406`, one CRITICAL correction R4-001 plus 5 advisories; `review-b4ff6bec03917684`, 3 advisories; all fixed), mostly tests, in one PR because the revocation and cancel tests must ship with the forwarding code.

T14b1 result and slice boundary: the phone keeps its Mac's relay dial data at pairing (validated with the pinned Orca offer schema at write and read) and `reconnect.ts` dials with the resume credential, runs the shared E2EE v2 handshake (`openChannel`, extracted from pairing), proves the connection key, and serves `host.info`, `session.list`, `subscribe` and `unsubscribe` with a bounded inbox for push bursts and an idle probe for half-open links. Phones paired before this change must re-pair to reconnect. About 900 authored lines (`ba31de5` plus the review fixes), mostly tests, over the ~400 target because the review's burst, timeout and liveness fixes belong with the transport (`review-9cdf9c02fe20faaf`, 5 advisories, all fixed). Head pin waits for T25; backoff, AppState and the debug UI are T14c.

### L36

T14a result (2026-12-09): `ControlHandle::confirm_resume(basis_conn_id)` queues the relay's `device-resume-confirm`, and `serve` sends it once per authenticated `resume` connection, only after the proof is accepted and `authenticated` is written (`Serve::serve_connection_with` runs a hook there; it never runs for a refused connection, and `conn-open` of kind `invite` is not served at all). The answer (`device-resume-confirmed` with `renewed`, or `control-error`) is never a gate: `Phone reconnect credential renewed` is printed for `renewed: true`, and `Phone reconnect credential not renewed; …` once per streak for an error or an unqueued request. A real relay answers `renewed: true` for a freshly installed credential (pinned test). This closes the L33 follow-up that `serve` did not renew. The activation result and the pairing wire are unchanged. Owner decisions for the phone slices: promote an `unconfirmed` record on the first authenticated reconnect; dial the stored `cellUrl`, and report re-pair on failure; detect a network change by socket close, a liveness probe and `AppState` (no NetInfo until the A22 shows slow detection); a debug line `reconnect: authenticated locked=<bool>` plus an owner-run table in T14c; a runbook line that records paired before T14 must pair again.

T14a result and slice boundary: `serve` renews a reconnecting phone's relay resume credential (`device-resume-confirm`) once per resume connection, only after the phone's connection-key proof is accepted, only when the relay-device sidecar maps that phone to the connection's `relayDeviceId`, and only on the control session that announced the connection; three distinct static lines say why a renewal was skipped. About 890 authored lines (`a691e3b`, `28df936`, `a478a37`), mostly tests, over the ~400 target because two review rounds (`review-400f4ecb27ee3ced`, 5 advisories; `review-d9f7431172e0671b`, 4 advisories; all fixed) added the device and session bindings, which must ship with the renewal itself. Owner decision (Engram 8245): T25 is built before the phone head pin, so the order is T14a, T14b1, T25, T14b2, T14c.

### L37

Owner decision (2026-12-09): "Build the full check (T25) first". The phone must refuse a registry head that does not extend its pin and verify the extension itself. T25 is split: **T25a** (this entry: the host side and shared vectors) and **T25b** (the pure TypeScript verifier in `apps/gentle-mobile/src`, tested against the same vectors; no reconnect wiring, which stays with T14b2 and PR #92).

T25a result: `serve`'s `host.info` now answers `since_counter` and `include_pinned` (`docs/PROTOCOL.md`, reconnect envelope). `records` holds the registry records with a counter greater than `since_counter` (exclusive), at most `MAX_HOST_INFO_RECORDS` = 256 per reply (the current value; EPIC-5 may revise it); `pinned_record` is the record at `since_counter` when `include_pinned` is set; a `since_counter` that is not an integer from 0 to 2^53 - 1, is 0, or is above the head, a wrong-typed flag, or a non-object `params` returns `{"error":"invalid"}` with nothing else. The chain is held with the verified head as a shared `Arc`, so the per-request clone stays cheap, and it follows the host's reload (a change is served only after the 2 s poll applies it). `docs/vectors/registry-pin.json` (generated by `crates/phone-pin/tests/vectors.rs`, which also fails when the file is stale and runs every case through `phone-pin`) holds the pin encoding, pairing and extension cases for T25b.

Why `host-trust` is not used (the T25 row said it would be): the phone verifies and the host only serves. The host does not receive the phone's pin (only a counter), so `check_phone_pin` has nothing to compare; the slice of `Loaded.records` is the same content as its `CatchUp.records`. The host-side fresh pin check (`check_phone_pin_fresh`) therefore stays unwired in `serve`.

T25b result: `apps/gentle-mobile/src/registry-pin.ts` is the pure phone verifier (record and pin decoding, `pinFromPairing`, `checkFirstPage`, `checkNextPage` and the `verifyExtension` driver over an injected `call`), mirroring `phone-pin`; it uses only `@noble/curves/p256` and `@noble/hashes/sha256`. `scripts/test-registry-pin.mjs` runs every case of `docs/vectors/registry-pin.json` (21 extension, 1 + 4 pairing, 1 + 6 pin encoding) plus the driver with a fake host. Driver-only refusals with no Rust counterpart: `MalformedReply` (wire shape, Base64, record decoding or any host error other than `invalid`), `NoProgress`, `TooManyPages` (more than (head − pin counter) / 256 + 1 pages, so a host that serves short pages is refused, or more than 100 pages), `PinUnsupported` and `HeadChanged`. `HeadChanged` refuses any page after the first whose reported head (counter or digest) differs from the head page 1 reported, whether it is higher or lower, so the page budget computed from page 1 stays valid; the phone retries the whole verification on its next reconnect. A `pinned_record` of JSON `null` is treated as absent (`PinnedRecordMissing`). Nothing is stored or wired; T14b2 wires it. Review `review-d3d7fe8c3d2aa4ec` approved with 3 advisories, all fixed.

Slice boundary: see the PR for the line count. `Cargo.lock` changed only for the new `phone-pin` and `registry` entries in `gentle-remote-host` and the `hex` and `serde_json` dev-dependencies of `phone-pin`.

### L38

Owner decisions (2026-12-09), verbatim:

- O1: "What pairing reported (Recommended)". The activation reply's `head.digest` is the confirmed digest until T12's 1d screen. A moved head is extended silently through the signed chain.
- O2: "Stop at once, with a Try again button (Recommended)". `proof_refused` marks the record `revoked` at once; nothing is deleted.

T14b2 result: `reconnectSession` (`apps/gentle-mobile/src/reconnect-session.ts`) runs the T25b pin check on every reconnect and is the only caller that hands out a connection. First pin: the record at the counter pairing reported, accepted only if its digest is the one pairing reported, then extended to the current head (O1). After `authenticated` the pin step runs first and an `unconfirmed` record is then promoted to `activated`; both are idempotent, so a crash between them is repaired by the next reconnect (a zero-length extension, then promotion). `ready` carries `promoted`. `proof_refused` marks the record `revoked` (new record state) and returns `{kind:'revoked'}`; a revoked record is never dialled (the stored state wins over the caller's copy) and nothing is deleted; `clearRevoked(conn)` returns it to `unconfirmed` for T14c's "Try again" (O2). A record with no pin and no head returns `needs_confirmation` with the head and its record after `host.info {include_head:true}`, and `confirmPin` pins it only when the shown digest matches (`ConfirmedDigestMismatch` otherwise). The A3 TODOs in `pairing-registration.ts` are removed. If the revoked mark cannot be written the result is still `revoked` and the next dial asks again.

Slice boundary: part A (`1f3c711`) plus part B, about 900 lines in total. T14c (the screen: Try again, confirmation, status) is pending.

T46a1 result and slice boundary (2026-12-09): the issuer gains an enrolment store (`<key file>.enrol`, same permission, lock and atomic-write rules as the key file; reloaded when its inode, size or mtime change), the `enrol`, `revoke` and `list` commands (`list` never prints a public key), and a pure signed-request verifier (`mint_auth`: length-prefixed canonical message over domain, method, path, keyid, timestamp, nonce and body hash; P-256 compact low-S signatures; keyid = base64url SHA-256 of the SEC1 point; a 60 s skew window; a bounded nonce cache that refuses rather than evicts a live nonce; per-host and global token buckets, spent only after authentication). `crates/issuer/tests/vectors/mint-request.json` pins the exact bytes for the host signer (T46b reimplements the 15-line builder against it). No HTTP route or deploy change yet (T46a2). About 1,190 lines, half of them tests, over the ~400 target because the store, CLI and verifier share one review. Review: 4 rounds (the last, `review-20a788769d913308`, approved with advisories). The owner capped it with "Fix these and allow one more round", then opened the PR with no further review; later fixes covered the nonce cache (expiry per entry, a 44-nonce per-key share, a monotonic clock owned by the gate), the 1 MiB enrolment cap with `prune`, and version 2 of the file. Hand-off for T46a2 (the `POST /v1/issuer/mint` handler, limits and deploy): map `MintError::Unauthorized` to the static 401, `RateLimited` and `CacheFull` to 429 with `Retry-After`, and `Internal` to a static 500; log `CACHE_FULL_LOG` throttled (no key ids or headers); and add a handler-level test that asserts the status and the log line for each `MintError` variant.

### L39

Owner decision (2026-12-09), verbatim: "A long lock, with a permanent notification". The phone keeps the relay connection through a lock of any length, using an Android foreground service with a permanent notification while connected.

T14c result: three slices. **T14c-1** (`c0e46ee`): `apps/gentle-mobile/src/reconnect-controller.ts`, a pure state machine (idle, connecting, backoff, ready, stopped) over an injected `reconnectSession`. Backoff is 1 s doubling to 30 s with ±20 % jitter and resets after 30 s up; `relay_refused` is retried 3 times and the 4th refusal stops as `repair_needed`. `AppState` back to `active` ends a backoff early (not within 2 s of the last dial), probes a ready connection after a short absence, and redials after 30 s or more in the background. Every attempt has a generation: stale callbacks and frames are dropped and a late connection is closed. The followed session is re-subscribed after every reconnect with no `since`, so the host sends a fresh `session.resync`; a session missing from the new list is dropped. `trust_list_changed`, `revoked`, `needs_confirmation` and `repair_needed` stop and are surfaced. **T14c-2** (`50e84fb`): `GentleKeystore` gains `isDeviceLocked` (`KeyguardManager.isDeviceLocked`) for the evidence line `reconnect: authenticated locked=<bool>`, and a `ConnectionService` (foreground service, type `specialUse`, low-importance ongoing notification with fixed text `Connected to your Mac` or `Reconnecting to your Mac`, promoted in `onCreate`, not sticky, stopped on task removal). `reconnect-manager.ts` keeps one controller per paired record and drives the service; `connection-service.ts` is the pure glue (it asks for the notification permission once); `event-log.ts` is a 200-line ring buffer that never prints frame content; `ReconnectDebug.tsx` is the debug screen (Macs, sessions, follow, log, Try again, trust-list confirm, trust list changed), `__DEV__` only. The service and the reconnect run in release builds too. The debug APK builds with targetSdk 36 and the service and its permissions are in the merged manifest; `pnpm test` 264 passed and typecheck clean at that commit. **T14c-3** (this PR): the owner run table in [`docs/runbooks/reconnect.md`](../../docs/runbooks/reconnect.md), plus a pointer in the mobile README.

Android facts verified against the Android developer documentation and AOSP source (Dec 2026):

- **Service type:** `specialUse`. `dataSync` is excluded because on a target of 15 or later it is limited to 6 hours in 24 while the app is in the background, which contradicts a lock of any length; `connectedDevice` needs a runtime prerequisite (a declared network-state permission or a granted Bluetooth one) unrelated to what we do; `remoteMessaging` is meant for text messages between devices. The timeout page says the limit "currently only applies to `dataSync` and `mediaProcessing`". The manifest declares `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE` (a normal, install-time permission) and `POST_NOTIFICATIONS` (runtime on Android 13+; if denied the service still runs and its notice shows only in the Task Manager), and a `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` explanation (reviewed on Play, irrelevant to this private build).
- **Doze and the freezer:** the public Doze page says Doze suspends network access and lists no foreground-service exemption. The AOSP code (`NetworkPolicyManager.isProcStateAllowedWhileIdleOrPowerSaveMode`: a process state at or above a threshold, or the network capability, is allowed) and `OomAdjuster` (a regular foreground service gives `PROCESS_STATE_FOREGROUND_SERVICE`) say a foreground-service process keeps network. The value of `FOREGROUND_THRESHOLD_STATE` could not be read in this session, so this is a reading of the source, not a proven fact. The cached-apps freezer (Android 11+, 10 s after a process becomes cached on 14+) freezes cached processes only; a process with a foreground service is not cached. This too is an inference, and the run checks both (steps 7 and 8, with `dumpsys deviceidle force-idle`).
- **Process:** the service runs in the app's own process (no `android:process`), so the React Native JS thread keeps running and no headless task is needed.
- **Background start:** Android 12 and later refuse to start a foreground service from the background (`ForegroundServiceStartNotAllowedException`). Hence the service runs while any controller is connecting, backing off or ready, not only when ready; the text says which. `targetSdk` is 36 (React Native 0.88 default; `app.json` sets none); the Galaxy A22 runs Android 13.

Slice boundary: about 1,700 authored lines over the three slices, mostly tests (T14c-1 about 930, T14c-2 about 770, this PR's docs about 150), over the ~400 target because the controller's backoff, AppState, stale-generation and re-subscribe cases, the glue and the log each need their own cases. The three new T14c-2 test files are in the `test` script from `50e84fb`.

Device checks pending the owner run (runbook steps in brackets): the permission prompt and notification text [4]; `dumpsys activity services dev.gentleremote.mobile` showing the special-use type [5]; a reconnect on cellular while locked, with `reconnect: authenticated locked=true` and the host's `Phone connected` [7]; a lock of 15 minutes or more and a forced Doze [8]; the followed session resyncing after unlock [9]; the revoke negative [10]; the notification clearing when the app is swiped away [11]. Samsung battery optimisation may still restrict the service; the runbook says to set the app to Unrestricted. T14 stays open until that run passes.

T14d result (2026-12-09, A22 run): the A22 proved `reconnect: authenticated locked=true` at 21:39:35 with no unlock, after the phone's JS timers were moved onto the foreground service's native tick (T14d-1, PR #101, merged). T14d-2 (this slice) fixes what the run exposed: only relay close code 4401 counts as `relay_refused` toward the pair-again limit, while 4404 (seen while `serve` restarted), 4408, 4409, 4429 and 4503 back off as `host_offline` and log `reconnect: dial failed (host_offline 4404)`; unlock after 30 s or more probes the connection instead of redialling when the connection service is running; the controller starts from `AppState.currentState`, so the detail line no longer says `appState=unknown`; and the runbooks record the run's findings (`pair` and `serve` must not run together, Metro without `CI=1`, `--agent-dir`, the bridge extension, the Wi-Fi off/on and keyguard commands, open the app once with the screen on).

T46a2 result and slice boundary (2026-12-09): `serve --mint-enabled` (or `ISSUER_MINT_ENABLED`, off by default) mounts `POST /v1/issuer/mint`; when off the router is unchanged and the route is 404. With it on the issuer fails at boot on an insecure enrolment file. The handler caps bodies at 1 KiB (413), admits through `MintGate`, maps `Unauthorized` to a static 401, `RateLimited` and `CacheFull` to 429 with `Retry-After: 10` (a full cache logs one throttled line), `Internal` to a static 500, and mints the enrolled tuple for 300 s in `spawn_blocking` (`200 {token, exp}`, `Cache-Control: no-store`); no key ids, headers or tokens are logged. `deploy/relay-docker/compose.mint.yaml` routes only `/v1/issuer/mint` through Traefik and joins the issuer to the proxy network; `deploy.sh` adds it when the settings file sets `ISSUER_MINT_ENABLED=true`; `test-deploy.sh` proves the default adds nothing and that no rule routes the key list. `docs/runbooks/issuer-mint.md` covers the one-time SSH enrol, revoke, list and prune. About 900 lines with tests, over the ~400 target; the HTTP tests belong with the route. T46b (the Mac signer and `HttpTokens`) follows.

T39/T41 wire spec (lane C, owner decisions 2026-12-09: biometric-or-device-credential approval key with per-use auth; the bridge verifies the signed registry itself; the phone answers tool permission prompts and `ask_user` questions): [PROTOCOL.md, Signed phone requests](../../docs/PROTOCOL.md#signed-phone-requests-t39-t41) fixes the length-prefixed signed messages (with the session revision the user saw), the approval content digest, the replies and the replay rules. The shared vectors are `docs/vectors/phone-requests.json`, produced by the new `crates/phone-request` (no I/O). T39 and T41 build against them; free-text `ask_user` answers are out of scope for v1.

T23 result (2026-12-09): `signApproval` signs through a BiometricPrompt with a CryptoObject on the approval key (strong biometric or device credential, owner decision Engram 8249), with typed failures and one settle-once path (120 s watchdog; a saved or finishing activity rejects `unavailable`). `approvalRefusesWithoutAuth` proves the key cannot sign without authentication: on the A22 (API 33) a per-use key fails `sign()` with `KeyStoreException` `ERROR_USER_AUTHENTICATION_REQUIRED`. A22: `approval-no-auth: PASS`, `approval: PASS (tee)`. `src/phone-request.ts` ports `crates/phone-request` and passes every case in `docs/vectors/phone-requests.json`. Slice boundary: about 560 authored lines, above the ~400 target, because the native prompt, the refusal probe and the TS port are checked together. The interactive fingerprint check happens with the owner once the T41 approval sheet exists. Follow-ups from review: the API 31/32 refusal message match (R3-002), checking the key accepts the device credential (R3-003), and tests for the JS error mapping and low-S normalisation (R3-004).

T41 slicing (2026-12-09): the bridge side of signed approvals is about 1,500 authored lines, so it ships in four slices. **T41a** (protocol crate `Command::PermissionRespond` and `Frame::PermissionResult`, TS frames and a strict parser, goldens, PROTOCOL.md) and **T41b** (`phone-request.ts` in the bridge, checked against `docs/vectors/phone-requests.json`) ship together in one PR of about 800 lines, over the ~400 target because the wire contract and its verification primitives are reviewed together. **T41c** (the bridge reads and verifies the signed registry and the host public key) and **T41d** (approval events from the T40 hook, `permission_respond` dispatch, idempotency) follow. Owner decisions (Engram 8252): the approval text is shown exactly, and a request too long or with control or format characters is not offered (the Mac answers); the bridge finds the trust files through `GENTLE_REMOTE_REGISTRY_FILE` and `GENTLE_REMOTE_IDENTITY_FILE`. The host fingerprint is SHA-256 of the 32-byte host public key, the same in `serve` (lane D).

T41d result (2026-12-10): the bridge offers pending T40 decisions to the phone as `approval` events (exact text; not offered when too long, odd characters, no options or 16 pending) and resolves them from a signed `permission_respond` verified in the spec order against the T41c trust store; first resolver wins, idem keys 64 per device stored only on resolve. Slice boundary: about 1,050 authored lines (about 300 production), over the ~400 target, because the coordinator, dispatch and their end-to-end tests are reviewed together. Not yet proven against the T40 hook in a live TUI (fake hook only); that check comes with lane D slice B and the phone sheet.

T39 lane D slice A result (2026-12-10): `serve` verifies a signed `session.prompt` (schema, device in the registry, expiry window, signature with the host fingerprint SHA-256 of the 32-byte host public key, idempotency) and writes it to the live session's Gentle Shell feed inbox as a `send_prompt` action through the new `shell-client` inbox writer. Idempotency keys are in flight until a task that outlives the request settles them; an in-flight duplicate is `pending`, a delivered one `replayed`. The write waits at most 5 s and the bridge view at most 5 s; `createdAt` is derived from the signed expiry so the feed's 60 s staleness limit bounds a replay after a restart. `serve` prints `Prompt not delivered: <class>` once per class. Off by default: the `serve` command does not enable it yet (slice C wires it). Slice boundary: about 2,000 authored lines (about half tests), over the ~400 target, because each of four review rounds added fixes; owner capped review after round 3 (Engram 8254). Follow-ups from the final review (`review-1dc5630fcd631d26`): open the inbox folders once and write relative to the descriptor (openat/linkat) to close a same-user swap window (R1-001); tag in-flight keys with a reservation id so a late settle after expiry cannot touch a reused key (R3-001); a request whose expiry is in the last 30 s is accepted then refused stale by the feed: narrow the window or report it (R3-002); run `session.prompt` off the connection loop so a slow prompt does not delay subscription frames (R3-003); a serve-level `pending` test (R3-004).

T41 phone result (2026-12-10): the approval sheet shows a pending `approval` event exactly (tool and full scrollable message, or the question with one button per option), offers no Approve when the digest does not match the displayed fields or the text cannot be verified, signs `respond_message` with the biometric approval key and sends `permission.respond`. A22 through the relay: the system fingerprint prompt appeared, the owner's fingerprint was accepted, the phone signed and sent the answer, and `serve` refused it as `unauthorized` (expected until lane D slice B forwards it). Cancel keeps the sheet; expiry shows a note; back closes the sheet first; footers sit above the navigation bar. Slice boundary: about 1,100 authored lines with tests, over the ~400 target, because the store, sheet, signing path and review fixes were checked on the device together. Follow-ups: pending approvals across a resync need the host snapshot (lane D slice B); a native navigation-bar inset if the heuristic fails on another device.

T41 host result, lane D slice B (2026-12-10): `serve` verifies a signed `permission.respond` (schema, expiry window, signature with the device's registry approval key and the host fingerprint) and forwards it to the session's bridge as `permission_respond` with the device fingerprint; the bridge re-verifies and resolves the pending T40 decision. Replies: `resolved` and `already_resolved` as results; `conflict`, `expired`, `invalid`, `unauthorized` as errors; `pending` when the 5 s deadline passes after the command was written. `serve` prints `Approval not delivered: <class>` once per class. Off by default (`open_signed`); slice C wires the `serve` command. Slice boundary: about 1,550 authored lines (about 800 tests), over the ~400 target, because the forward, its mapping and the review fixes were checked together.

T39 phone result (2026-12-10): the session screen has a reply box; each reply is signed with the biometric approval key and sent as `session.prompt`. A22 through the relay with `serve --allow-phone-input` (12:14): the owner's fingerprint was accepted, Gentle Shell ran the reply, and the phone feed showed the prompt and the agent's answer. All five demo steps now pass. The first try was dropped as stale: the phone fixed a 60 s expiry before the fingerprint and `serve` dates the Gentle Shell action at `expires - 60`; the phone now uses 85 s. Follow-up: `serve` reads the desktop outbox result so feed refusals (`stale`, `question_open`) reach the phone instead of silence. Slice boundary: about 750 authored lines with tests, over the ~400 target, because the sender, the UI, its draft store and the review fixes were checked together.
