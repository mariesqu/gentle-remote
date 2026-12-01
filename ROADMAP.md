# Roadmap
Planning estimate for v1: 96–115 developer-days (about 12–15 calendar weeks with two engineers), re-baselined at the EPIC-0B go/no-go. Scope: lean v1, Android first ([VISION.md](docs/VISION.md#v1-scope)). Details: [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).

- [ ] EPIC-0A Paper audit (3d)
- [ ] EPIC-0B Feasibility spikes and go/no-go (10d)
- [ ] EPIC-1 Shared Gentle runtime (15–20d, parallel with 2 and 3)
- [ ] EPIC-2 Native Rust relay transport and token issuer (10–13d)
- [ ] EPIC-3 E2EE v2 and device pairing (12–15d)
- [ ] EPIC-4 Walking skeleton: Android read-only subscribe over cellular (5d)
- [ ] EPIC-5 Remote protocol v1 (8d)
- [ ] EPIC-6 Gentle Mobile v1, Android (15–20d)
- [ ] EPIC-7 Desktop remote settings and lifecycle (6d)
- [ ] EPIC-8 Hardening and release (12–15d)
- [ ] Post-v1 backlog: iOS, push, multi-host, Git, agents, Engram, GenUI, headless host

## Decision log
- 2026-12-01 — Plan owned by this team; revised after independent review.
- 2026-12-01 — v1 is the lean core; everything else is post-v1.
- 2026-12-01 — Android ships first; iOS post-v1.
- 2026-12-01 — Runtime extraction lands as upstream-PR-shaped commits on a local `gentle-shell-gpui` branch; nothing is pushed until the owner approves.
- 2026-12-01 — E2EE v2 only; legacy handshake rejected.
- 2026-12-01 — Remote approvals are signed by a user-authentication-bound hardware key and verified by the host.
- 2026-12-01 — Phase 0 split into a paper audit (0A) and throwaway feasibility spikes (0B) with an explicit go/no-go.
