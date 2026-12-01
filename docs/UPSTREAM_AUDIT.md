# Phase 0: upstream audit
Status: incomplete; prior inspection identified candidate modules, not compiled interoperability. Pin exact commit SHAs and record file/line evidence, license, dependencies and reuse/port decision for each.
- https://github.com/Gentleman-Programming/gentle-shell : Tower, RPC, interactive host environment, permissions and extensions.
- https://github.com/Gentleman-Programming/gentle-shell-gpui : Cargo workspace core/pi-rpc/app; core transcript, hydration, gentle_state, activity, sessions, tools, tower, profiles, engram, GenUI, Git; pi-rpc PiProcess spawn/request/respond_ui/shutdown and Incoming event handling. Trace actual GPUI ownership and serialization.
- https://github.com/stablyai/orca : cloud/packages/relay-contract, cloud/apps/relay, src/main/runtime/rpc/relay-transport.ts, mobile-socket-wiring.ts, mobile/src/transport and mobile/app (candidate paths; verify at pinned commit).
Audit registration/admission, director/cell routing, framing, limits, heartbeats, handshake, key derivation, nonce/counter rules, QR format, trust persistence, revocation, mobile coupling, hosted-service dependencies and self-host deployment. Extract golden fixtures and verify licensing/attribution. Record unknowns and blockers. Do not invent missing wire formats or assume all mobile code is portable.

## Audit pass 1 — 2026-11-30 (source evidence, not execution)
Pinned complete recursive trees:
- [Gentle Shell d351ebc](https://github.com/Gentleman-Programming/gentle-shell/tree/d351ebcde747ff4be9ef18a633510f5c7e8b776b)
- [Gentle Desktop 767ebe3](https://github.com/Gentleman-Programming/gentle-shell-gpui/tree/767ebe3d393204443b8d7c859173cf9dbdeb885e)
- [Orca 8e2fc87](https://github.com/stablyai/orca/tree/8e2fc8760f659832fbe5e1d948526348839034f4)

### Gentle integration evidence
- [Tower server L169–222](https://github.com/Gentleman-Programming/gentle-shell/blob/d351ebcde747ff4be9ef18a633510f5c7e8b776b/lib/tower-server.ts#L169-L222): loopback binding, origin/token checks. Keep local; not remote gateway.
- [Cargo workspace L1–17](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/767ebe3d393204443b8d7c859173cf9dbdeb885e/Cargo.toml#L1-L17): three crates, Rust 2024, MIT metadata, serde and async-channel existing.
- [Core L1–61](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/767ebe3d393204443b8d7c859173cf9dbdeb885e/crates/core/src/lib.rs#L1-L61): UI/OS-independent logic.
- [Pi RPC L1–45](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/767ebe3d393204443b8d7c859173cf9dbdeb885e/crates/pi-rpc/src/lib.rs#L1-L45): JSONL process boundary; preserve.
- [Events L31–193](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/767ebe3d393204443b8d7c859173cf9dbdeb885e/crates/app/src/features/session/events.rs#L31-L193): event handling remains coupled to GPUI Window/Context. Core alone is insufficient. Extract existing handling, not a parallel runtime.
- [Session RPC L80–182](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/767ebe3d393204443b8d7c859173cf9dbdeb885e/crates/app/src/features/session/rpc.rs#L80-L182) and [L472–499](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/767ebe3d393204443b8d7c859173cf9dbdeb885e/crates/app/src/features/session/rpc.rs#L472-L499): existing process/request paths and subscription snapshot/seed/refresh methods. Audit reuse before adding new subscriptions. Session state.rs includes Desktop state machine and backend models; trace all state writers before extraction.

### Orca evidence and critical deployment blocker
- [Cloud README L66–100](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/cloud/README.md#L66-L100): public runtime, private production Terraform and runbooks; local build/test documented. README claims signing key only required, but actual schema contradicts it.
- [Config L39–85](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/cloud/apps/relay/src/config.ts#L39-L85): combined/director/cell modes; required public/cell URL, auth issuer, JWKS URL, signing key, admin audience and deployment account. Combined mode is promising, not proven deployable independently.
- [Token verifier](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/cloud/apps/relay/src/authentication/relay-token-verifier.ts): ES256 JWT, issuer/audience and host-control purpose; claims sub, prof, relayHostId, exp, optional org. Need a legitimate self-host identity issuance path; do not disable verification or use hosted credentials without authorization. Candidate: configurable trusted issuer with compatible claims, pending full registration audit.
- [Relay contract exports](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/cloud/packages/relay-contract/src/index.ts): control, credentials, director, host proof, limits, resume, splice state and scalars. Treat these as normative.
- Correct current host paths: [CloudRelayTransport](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/src/main/runtime/rpc/transports/relay-transport.ts#L1-L150), [MobileSocketWiring](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/src/main/runtime/rpc/mobile/mobile-socket-wiring.ts#L1-L150). Original candidate paths returned 404. Transport has per-connection sockets, invite/resume tickets, generation, 1 MiB payload limit; wiring separates authenticated plaintext dispatch and device registry. Port both lifecycle boundaries rather than one generic socket.
- [Pairing offer](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/src/shared/remote-runtime/pairing/mobile-relay-pairing-offer.ts): offer v2, relay subversion 1, E2EE framing 2, canonical HTTPS origins and pinned 32-byte key, invite validity up to ten minutes plus skew. Relay supports mobile scope, not runtime scope. Existing QR should be adapted only after verifying no direct fallback is required.
- [E2EE channel](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/src/main/runtime/rpc/mobile/e2ee/e2ee-channel.ts#L1-L150): hello/auth/ready states, legacy and v2 paths, transcript binding and handshake deadline. [Legacy crypto](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/src/shared/remote-runtime/e2ee/node/e2ee-crypto.ts): TweetNaCl box; not evidence of v2 primitives. [Host proof transcript](https://github.com/stablyai/orca/blob/8e2fc8760f659832fbe5e1d948526348839034f4/cloud/packages/relay-contract/src/host-proof-transcript.ts): separate host-admission proof uses Curve25519-XSalsa20-Poly1305 and HMAC-SHA256; domain-separated transcript and big-endian integer encoding. Do not conflate with mobile E2EE v2.
- Mobile tree includes pairing journal, recovery and ticket exchange; transport encryption and connection supervisor; recorded pairing goldens under mobile/rpc-foundation/goldens. Reuse after mapping Orca-specific runtime dependencies.
- Push gateway is separate, documented in cloud README L36–64; needs APNs/FCM infrastructure. Defer to EPIC-07, preserve privacy.

### Licensing
Gentle Shell root LICENSE MIT (Mario Zechner); Orca root LICENSE MIT (Lovecast Inc.); Gentle Desktop Cargo metadata MIT, no root LICENSE located in recursive tree. Verify notices and transitive dependencies before copying or distributing; no upstream code copied in this pass.

### Remaining exit gates
Open gates split on 2026-12-01: tracing gates belong to EPIC-0A (paper audit); gates that need running code belong to EPIC-0B (spikes). See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).
- [x] Pin source revisions and inspect trees.
- [x] Identify core/GPUI integration and current Orca host boundaries.
- [x] Identify relay configuration and identity dependency.
- [ ] (0A) Trace director/control/attach/resume state machines and all credentials to exact handlers.
- [ ] (0B) Identify independent issuer and deployment topology; execute unmodified combined relay integration test.
- [ ] (0A) Trace E2EE v2 primitives, key schedule, transcript, counters, device registry and revocation. (0B) Generate cross-language golden vectors.
- [ ] (0A) Trace session owner, commands, permissions and all GPUI-bound reducers. (0B, spike 4) Classify the extraction inventory, prove executor bridging, define DTO allowlist.
- [ ] (0A) Map mobile dependency graph; verify licenses and attribution (Gentle Desktop root LICENSE missing). (0B) Validate standalone build of reused modules.
- [ ] (0A) Confirm from source whether Orca pairing already includes host-side confirmation. (0B, spike 5) Prove whether adding one changes the wire.
- [ ] (0B) Confirm the 1 MiB payload limit against realistic snapshot and history sizes.
Phase 0 remains open. No production implementation, crypto selection or successful self-hosting claimed.
