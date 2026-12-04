# ADR-0015: Attach to Gentle Shell CLI sessions
Status: Proposed; go/no-go at EPIC-0B spike 4 (bridge spike). Supersedes ADR-0004, ADR-0005 and ADR-0006.

## Context
The owner prefers the Gentle Shell CLI over Gentle Desktop because the CLI is more stable (decided 2026-12-01). Source-read evidence from Gentle Shell [d351ebc](https://github.com/Gentleman-Programming/gentle-shell/tree/d351ebcde747ff4be9ef18a633510f5c7e8b776b) ([audit pass 2](../UPSTREAM_AUDIT.md#audit-pass-2--2026-12-01-gentle-shell-cli-attach-point)), not executed:
- The `gentle-desktop-feed` extension runs in TUI sessions, writes a bounded snapshot per session and accepts action files (`send_prompt`, `abort_turn`, `answer_question`, `set_permission_mode`, and others) from an owner-checked inbox.
- Tower is a loopback browser dashboard with polled summaries, no abort and no prompt answering.
- Pi RPC mode is exclusive per process and session files have no concurrent-writer lock.
- The Pi extension API lets an in-process extension observe and drive a session, but permission confirmations cannot currently be answered from outside.

## Options
1. Extract a GPUI-free runtime from Gentle Desktop (former ADR-0004). Rejected: depends on Desktop, which is out of scope, and on a large behavior-preserving refactor of its UI code.
2. Tower as attach point. Rejected: no abort, no prompt answering, polled summaries, loopback dashboard by design.
3. Spawn a second Pi RPC process on the live session. Rejected: RPC mode is exclusive per process, no session-file locking, and would duplicate session ownership (forbidden by AGENTS.md).
4. Existing feed (snapshot, inbox, outbox) plus our own extension package `gentle-remote-bridge` loaded in each TUI session for the live event stream and remote approvals.

## Decision
Option 4. The host daemon reads the snapshot and writes inbox actions for prompt, steer, abort and questions. The bridge extension streams ordered events with revisions and accepts remote approvals only after verifying the device signature and request digest itself; it never trusts the host daemon or another local peer to have verified them. If Gentle Shell lacks a permission-policy hook for remote approvals, the minimal change is made as upstream-PR-shaped commits on a local gentle-shell branch, never pushed without owner approval. Fallback if the spike shows no approval path: v1 approvals stay terminal-only and the phone shows "approve in terminal"; this is degraded scope and requires owner sign-off. Spike 4 also chooses the mechanism protecting the paired-device approval-key registry against same-user tampering; EPIC-1 M2 cannot start until that decision is recorded.

## Consequences
Desktop is not a dependency and is not planned. Each Gentle Shell process owns its session; closing the terminal ends it. The feed contract (schema `gentle-shell.desktop-action/v1`) and the Gentle Shell version are pinned and covered by compatibility tests against a real TUI session. Anything running as the same OS user can already drive a session through the feed; this is accepted residual risk ([THREAT_MODEL.md](../THREAT_MODEL.md)). Assumptions to verify in EPIC-0A: installed version ships the send_prompt/abort inbox, exact inbox filenames, agentDir resolution, permission hook existence.

Changes require owner review and a superseding ADR.
