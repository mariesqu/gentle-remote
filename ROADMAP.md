# Roadmap
Planning estimate for v1: 87–104 developer-days (sum of the epic ranges below). Serial critical path 75–89 days, about 15–18 calendar weeks with two engineers (see [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md#totals-and-critical-path)); re-baselined at the EPIC-0B go/no-go. Scope: lean v1, Android first ([VISION.md](docs/VISION.md#v1-scope)).

- [x] EPIC-0A Paper audit (3d) — closed 2026-12-01, audit passes 2–3 in docs/UPSTREAM_AUDIT.md
- [ ] EPIC-0B Feasibility spikes and go/no-go (10d)
- [ ] EPIC-1 Gentle Shell bridge (8–10d, parallel with 2 and 3)
- [ ] EPIC-2 Native Rust relay transport and token issuer (10–13d)
- [ ] EPIC-3 E2EE v2 and device pairing (12–15d)
- [ ] EPIC-4 Walking skeleton: Android read-only subscribe over cellular (5d)
- [ ] EPIC-5 Remote protocol v1 (8d)
- [ ] EPIC-6 Gentle Mobile v1, Android (15–20d)
- [ ] EPIC-7 Host CLI and lifecycle (4–5d)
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
