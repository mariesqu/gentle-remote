# ADR-0015: Attach to Gentle Shell CLI sessions
Status: Accepted 2026-12-03; EPIC-0B spike 4 GO with a Gentle Shell change ([evidence](../../spikes/04-bridge/RESULT.md)). Supersedes ADR-0004, ADR-0005 and ADR-0006.

> Proposed amendment: [ADR-0018](0018-local-channel-handshake.md) (pending owner review) would add a mandatory shared-secret handshake before any other frame on all three systems, and a Windows named-pipe transport; the unix socket, its modes and the peer-uid checks would stay as an extra layer on macOS and Linux.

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
Option 4. The host daemon reads the snapshot and writes inbox actions for prompt, steer, abort and questions. The bridge extension streams ordered events with revisions and accepts remote approvals only after verifying the device signature and request digest itself; it never trusts the host daemon or another local peer to have verified them. If Gentle Shell lacks a permission-policy hook for remote approvals, the minimal change is made as upstream-PR-shaped commits on a local gentle-shell branch, never pushed without owner approval. Fallback if the spike shows no approval path: v1 approvals stay terminal-only and the phone shows "approve in terminal"; this is degraded scope and requires owner sign-off. Spike 4 chose the mechanism protecting the paired-device approval-key registry against same-user tampering ([ADR-0010](0010-authorization.md), design B); the [M2 gate](../../spikes/README.md#m2-gate-canonical-definition) closed on 2026-12-04, so EPIC-1 M2 (remote approvals and signed commands) is no longer gated.

## Spike 4 outcome
- Hook: `requestToolConfirmation` in `extensions/gentle-ai.ts` is the single choke point for Normal-mode tool confirmations. The change (a small permission-pending listener registry, first resolver wins atomically, external decisions are allow-once or deny only, never a session or always grant) is carried on a local gentle-shell branch (`spike/remote-approval-hook`, [patch](../../spikes/04-bridge/gentle-shell-hook.patch)) and is not pushed or proposed upstream without owner approval (owner decision 2026-12-02). Auto mode and `ask_user` prompts are not covered. If the owner later rejects carrying the change, the fallback above applies.
- Local channel: a unix socket in agentDir (directory 0700, socket 0600, owner-checked, not a symlink), one per session (never a shared path, so concurrent sessions do not unlink each other; macOS `sun_path` is 104 bytes, long agentDir paths need a fallback decided in EPIC-1). Node cannot read peer credentials; the Rust host checks `peer_cred`, but this is defence in depth only.
- Bridge verifies signatures: any same-uid socket client, including the agent's own shell, can send commands, so the device signature check inside the extension is the authentication. The bridge never broadcasts a value usable as approval (the spike's nonce, sent in `permission_request`, authenticated nothing). Pending permissions are tracked per session.
- Feed inbox: the whole feed runs only when `PI_PROGRAM_STATUS_APP` is `gentle-shell` and an extension cannot disable the inbox. This is accepted residual risk (same-user processes already hold the user's privileges); an upstream opt-out is a follow-up request, not a v1 dependency.
- Registry protection is decided in [ADR-0010](0010-authorization.md); the M2 gate (closed 2026-12-04) is defined in [spikes/README.md](../../spikes/README.md#m2-gate-canonical-definition).

## Consequences
Desktop is not a dependency and is not planned. Each Gentle Shell process owns its session; closing the terminal ends it. The feed contract (schema `gentle-shell.desktop-action/v1`) and the Gentle Shell version are pinned and covered by compatibility tests against a real TUI session. Anything running as the same OS user can already drive a session through the feed; this is accepted residual risk ([THREAT_MODEL.md](../THREAT_MODEL.md)). Assumptions to verify in EPIC-0A: installed version ships the send_prompt/abort inbox, exact inbox filenames, agentDir resolution, permission hook existence.

Changes require owner review and a superseding ADR.
