# EPIC-0A — Paper audit
Source-read audit of pinned upstreams (Gentle Shell d351ebc, Orca 8e2fc87, Pi docs). No code, no execution. Output goes into docs/UPSTREAM_AUDIT.md as "Audit pass 3" with pinned `URL#L` evidence; unknowns become EPIC-0B spike questions.
Branch: docs/plan-revision (local, never pushed without owner approval).

## Specs
- S1 (plan, EPIC-0A): "Complete the source traces still open in UPSTREAM_AUDIT.md ... Exit criteria: every integration point has pinned `file:line` evidence and a reuse, port or replace decision; unknowns are listed as 0B spike questions."
- S2 Orca relay: director/control/attach/resume state machines and every credential (token claims, host proof, invite/resume tickets, generation) traced to exact handlers.
- S3 Orca E2EE v2: primitives, key schedule, transcript binding, nonces/counters, device registry, revocation; whether host-side pairing confirmation already exists.
- S4 Orca mobile: dependency graph of transport, pairing journal, connection supervisor; what is Orca-runtime-specific; licenses and attribution (incl. Gentle Desktop root LICENSE status, now history only).
- S5 Gentle Shell feed: exact inbox/outbox/snapshot filenames, `desktopFeedName`, agentDir resolution (`lib/agent-home.ts`), `lib/desktop-feed-answers.ts`, full `gentle-shell.desktop-action/v1` schema.
- S6 Gentle Shell permissions: whether an extension can resolve a tool-permission prompt (hook or API), and where permission decisions are made.
- S7 Command signing path (review finding R1-signed-command-enforcement-point, review-a612c44f6eaa7ea6): prompt/steer/abort currently travel via the feed inbox, which the bridge extension does not sit on. Determine whether the extension can receive and execute them itself (pi.sendUserMessage / ctx.abort) so it can verify signatures; recommend the path.
- S8 Signed-field definition for commands (review findings R1-signed-fields-domain-separation, R2-002): method tag / domain separation, meaning of request ID and nonce for device-initiated commands, who issues the nonce given the extension trusts no local peer. Record as a decision proposal.
- S9 Doc fixes from review-a612c44f6eaa7ea6: ADR-0010 host.info allowlist exemption; "to be validated by" tense in ADR-0010/0011; spike-4 registry item stated as required decision with no-go consequence; ADR-0010 also tied to spike 4; fix SECURITY.md anchor link.
- S10 Installed Gentle Shell version vs pinned d351ebc (needs owner OK to read outside the project).

## Tasks
- T1 S2 Orca relay trace — explore — done (Audit pass 3)
- T2 S3, S4 Orca E2EE, pairing, mobile, licenses — explore — done (Audit pass 3)
- T3 S5, S6, S7 Gentle Shell feed, permissions, command path — explore — done (Audit pass 3)
- T4 S1, S8, S9 write Audit pass 3, decisions and doc fixes — inline — done (commit below)
- T5 S10 installed version check — done (owner OK 2026-12-01)

## Log
- L1 (user, 2026-12-01): "fix these in one small follow-up commit, together with the earlier open items and then start EPIC-0A"
- L2: follow-up committed as 7beb52b; review review-a612c44f6eaa7ea6 approved with 10 advisory findings, folded into S7–S9.
- L3: Pass 3 findings: relay self-hostable in combined mode with our own ES256 issuer; Orca pairing has no host-side confirmation (we add it); no host-key forward secrecy (spike 3); Gentle Shell has NO API for an extension to resolve a permission prompt, so remote approvals need a Gentle Shell change or the terminal-only fallback; signed commands go through the bridge extension, not the feed inbox; pass-2 claim about 'RPC input is not a live human decision' not found at the pin (corrected).
- L4: Audit pass 3 committed as e4a26a2, review review-a9955569e021fe18 approved; wording findings fixed in the follow-up commit. Remaining open: T5 (installed Gentle Shell version, needs owner OK). Relay-limit and credential constants in pass 3 cite files without exact lines; spikes 1 and 6 re-check them.
- L5 (user, 2026-12-01): "yes, do it" (installed-version check). Installed: gentle-shell 5.1.0 / pi 1.6.0, package gentle-pi 5.1.0 under ~/.gentle-shell/versions/5.1.0-1.6.0. Pinned d351ebc package.json is also 5.1.0. Byte-identical to the pin: lib/desktop-feed-actions.ts, desktop-feed-store.ts, desktop-feed-answers.ts, agent-home.ts, extensions/gentle-desktop-feed.ts; send_prompt, abort_turn and answer_question present. ~/.pi/agent/desktop was not inspected (blocked by safety policy; session data). EPIC-0A exit criteria met.
