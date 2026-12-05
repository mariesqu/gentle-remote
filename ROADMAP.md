# Roadmap
Planning estimate for v1: 98–121 developer-days (sum of the epic ranges below, including the 2–3 day EPIC-3 anchor access path item, confirmed 2026-12-04 (owner chose the own Keychain path)). Serial critical path 83–102 days, about 17–20 calendar weeks with two engineers (see [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md#totals-and-critical-path)); re-baselined at the EPIC-0B exit on 2026-12-03. Scope: lean v1, Android first ([VISION.md](docs/VISION.md#v1-scope)).

- [x] EPIC-0A Paper audit (3d) — closed 2026-12-01, audit passes 2–3 in docs/UPSTREAM_AUDIT.md
- [x] EPIC-0B Feasibility spikes and go/no-go (10d) — closed 2026-12-03, all six spikes GO ([spikes/README.md](spikes/README.md)); the [M2 gate](spikes/README.md#m2-gate-canonical-definition) closed 2026-12-04 (design B)
- [ ] EPIC-1 Gentle Shell bridge (10–13d, parallel with 2 and 3; M2 unblocked; EPIC-1 M2 owns the bridge-side fail-closed approval tests against the real registry and exits after EPIC-3, whose own exit is the registry, the verification library and host-side tests; the at most 2-day integration is absorbed by this 10–13d range, no estimate or schedule change; for the exclusion from the 2 days see [the dependency graph](docs/IMPLEMENTATION_PLAN.md#dependency-graph))
- [ ] EPIC-2 Native Rust relay transport and token issuer (10–13d)
- [ ] EPIC-3 E2EE v2 and device pairing (17–23d; includes a 2–3 day item for the extension's own anchor access path, confirmed 2026-12-04 (owner chose the own Keychain path), [ADR-0010](docs/adr/0010-authorization.md#anchor-acquisition-by-the-extension); decisions in [ADR-0016](docs/adr/0016-epic-3-registry-and-attestation.md))
- [ ] EPIC-4 Walking skeleton: Android read-only subscribe over cellular (5d)
- [ ] EPIC-5 Remote protocol v1 (8d)
- [ ] EPIC-6 Gentle Mobile v1, Android (18–25d)
- [ ] EPIC-7 Host CLI and lifecycle (5–6d)
- [ ] EPIC-8 Hardening and release (12–15d)
- [ ] Post-v1 backlog: see [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md#post-v1-backlog-not-estimated-in-v1) (Gentle Desktop is not planned)

## Epic numbering: original to current
| Original (roadmap at commit b06eb94, EPIC-00..08) | Current |
|---|---|
| EPIC-00 Upstream source and protocol audit | EPIC-0A paper audit, EPIC-0B spikes |
| EPIC-01 Native Rust relay transport | EPIC-2 |
| EPIC-02 Cryptography and device pairing | EPIC-3 |
| EPIC-03 Shared Gentle runtime | EPIC-1 Gentle Shell bridge (GPUI extraction dropped, ADR-0015) |
| EPIC-04 Remote protocol and API | EPIC-5 (EPIC-4 walking skeleton is new) |
| EPIC-05 Native GPUI integration | dropped; replaced by EPIC-7 Host CLI and lifecycle |
| EPIC-06 Gentle Mobile companion | EPIC-6 |
| EPIC-07 Advanced capabilities | post-v1 backlog |
| EPIC-08 Production hardening | EPIC-8 |

## Decision log
- 2026-12-01 — Plan owned by this team; revised after independent review.
- 2026-12-01 — v1 is the lean core; everything else is post-v1.
- 2026-12-01 — Android ships first; iOS post-v1.
- 2026-12-01 — Superseded by the CLI-only decision below: runtime extraction on a local `gentle-shell-gpui` branch is dropped.
- 2026-12-01 — E2EE v2 only; legacy handshake rejected.
- 2026-12-01 — Remote approvals, prompts, steer and abort are signed by a user-authentication-bound hardware key and verified by the bridge extension (the host only pre-filters).
- 2026-12-01 — Phase 0 split into a paper audit (0A) and throwaway feasibility spikes (0B) with an explicit go/no-go.
- 2026-12-01 — CLI-only host target: the host attaches to Gentle Shell CLI (terminal/TUI) sessions; Gentle Desktop is out of scope ([ADR-0015](docs/adr/0015-attach-to-gentle-shell-cli.md)).
- 2026-12-01 — Own extension package: `gentle-remote-bridge` ships separately; Gentle Shell itself changes only if a permission-policy hook is missing, on a local branch, never pushed without owner approval.
- 2026-12-03 — EPIC-0B exit: spikes 1, 2, 3, 5 and 6 GO; spike 4 GO with a Gentle Shell change. ADR-0002 (unmodified relay, own ES256 issuer), 0008, 0009 (v2 only), 0011 and 0015 Accepted; ADR-0010 Accepted with condition (condition met 2026-12-04, below).
- 2026-12-03 — Gentle Shell permission hook stays on a local gentle-shell branch, never pushed without owner approval (owner, 2026-12-02).
- 2026-12-03 — No forward secrecy against host-key compromise accepted as residual risk; fixing it needs an E2EE wire change (owner, 2026-12-02).
- 2026-12-03 — Approval key is a separate hardware-backed ECDSA P-256 Android Keystore key with per-use user authentication, registered by our own RPC; on-device signature after PIN verified on the host (spike 5).
- 2026-12-03 — Approval-key registry protected by an HMAC key in a Keychain item restricted to a self-signed local code-signing identity (owner, 2026-12-02; no Developer ID); superseded on 2026-12-04 (below).
- 2026-12-03 — Open gate: EPIC-1 M2 cannot start until the [M2 gate](spikes/README.md#m2-gate-canonical-definition) is passed (defined once there); otherwise approvals and signed commands fall back to terminal-only with owner sign-off. Closed 2026-12-04 (below).
- 2026-12-03 — Android key attestation is mandatory at approval-key registration (full chain to Google roots with revocation list, host-issued challenge, TEE or StrongBox, per-use auth, Gentle Mobile app id); registry carries a rollback counter also stored in the Keychain item; a paired but not activated device may call only `host.info` and registration (owner go-ahead on the EPIC-0B exit review findings, [L13](odd/tasks/epic-0b-spikes.md)). EPIC-3 14–18 → 15–20.
- 2026-12-03 — Estimates re-baselined: 96–118 days, critical path 81–99 days (EPIC-1, 3, 6 and 7 changed; see [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md#re-baseline-after-epic-0b-2026-12-03)).
- 2026-12-04 — M2 gate closed with design B (owner: "Close it with design B (Recommended)"): Secure Enclave presence-signed, hash-chained registry with a head-digest anchor and terminal fingerprint (the host prints it, the operator keeps a copy); paired phones pin the host head digest, counter and the pinned record's SE public key (pin library EPIC-3, wire field EPIC-5, storage and refusal screen EPIC-6, each counted once). The self-signed local identity is superseded for the registry. Residual: wipe plus rogue re-setup is caught only by the phone pin or the operator's kept fingerprint, and a phone's refusal is detection and alert only ([ADR-0010](docs/adr/0010-authorization.md), [L20](odd/tasks/epic-0b-spikes.md)). EPIC-1 M2 unblocked; no estimate change. The design is an owner decision of 2026-12-04, not an EPIC-0B exit decision.
- 2026-12-04 — Review follow-ups (gate closure notes): EPIC-1 M2 exit needs the EPIC-3 registry and runs the bridge-side fail-closed approval tests against it (EPIC-3 exits on the registry, the verification library and host-side tests); the bridge extension is to re-verify the full chain and anchored head digest every time it loads approval keys (to be built in EPIC-1 M2 on the EPIC-3 verifier library; anchor access via the extension's own Keychain path (decided 2026-12-04), [ADR-0010](docs/adr/0010-authorization.md#anchor-acquisition-by-the-extension)); the phone pins the head, counter and pinned record's SE public key after its own pairing record is appended and requests records through `host.info` with `since_counter` (head only before activation, bounded per response). At that date totals were unchanged (96–118 days, sum of the epic ranges) and critical path unchanged (81–99 days), since superseded by the 2026-12-04 anchor entries below: the at most 2-day M2 integration is EPIC-1 work absorbed by its 10–13d range and fits inside EPIC-4's 5 days. Assumption about what the 2 days exclude: see [the dependency graph](docs/IMPLEMENTATION_PLAN.md#dependency-graph).
- 2026-12-04 — Placeholder added at owner request, confirmed in EPIC-3: 2–3 dev-days for "make the host-handed anchor verifiable, or provide the extension's own anchor access path" ([L19](odd/tasks/host-foundation.md), [L22](odd/tasks/host-foundation.md)), marked as a placeholder until the anchor-acquisition decision, confirmed below ([ADR-0010](docs/adr/0010-authorization.md#anchor-acquisition-by-the-extension)). EPIC-3 15–20 → 17–23d; sum of the epic ranges 96–118 → 98–121 (low 3+10+10+10+17+5+8+18+5+12 = 98, high 3+10+13+13+23+5+8+25+6+15 = 121); critical path 81–99 → 83–102 days (3+10+10+17+5+8+18+12 = 83, 3+10+13+23+5+8+25+15 = 102); calendar 16–20 → 17–20 weeks. EPIC-3 ends at day 40–49, EPIC-4 at 45–54, EPIC-1 M2 at 42–51 (EPIC-3 end + at most 2), still inside EPIC-4's window. The 2-day M2 figure is unchanged (exclusion: [the dependency graph](docs/IMPLEMENTATION_PLAN.md#dependency-graph)). See [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md#totals-and-critical-path).
- 2026-12-04 — EPIC-3 owner decisions Q1–Q5 (answers in [epic-3 L5](odd/tasks/epic-3-e2ee-pairing.md)): anchor acquisition is the extension's own Keychain access path ([ADR-0010 amendment](docs/adr/0010-authorization.md#anchor-acquisition-by-the-extension): ACL widens, second access path, replace-both still passes); registry record is a fixed 233-byte binary layout, raw r||s signatures, head digest = SHA-256 of the full record; Secure Enclave and Keychain via `security-framework` (crates stay unsafe-free); attestation revocation list fetched at registration, 24 h cache, fail closed; provisional internal registration types until EPIC-5 ([ADR-0016](docs/adr/0016-epic-3-registry-and-attestation.md)). Estimate: the 2–3 dev-day item is confirmed (own Keychain path); EPIC-3 stays 17–23d, sums 98–121 (3+10+10+10+17+5+8+18+5+12, 3+10+13+13+23+5+8+25+6+15) and critical path 83–102 days unchanged; the 2-day EPIC-1 M2 integration only calls the reader.
