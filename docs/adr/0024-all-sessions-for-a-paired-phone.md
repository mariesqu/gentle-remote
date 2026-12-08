# ADR-0024: A paired phone sees all live sessions on its host

Status: Proposed 2026-12-08; the owner accepts at merge. Supersedes the workspace allowlist in [ADR-0010](0010-authorization.md) for v1.

## Context

ADR-0010 granted `session.operate` per paired device for an allowlist of workspaces. A phone saw nothing until the operator allowed a workspace with `gentle-remote allow` (EPIC-4 T7), and that allowlist needed a canonical workspace ID and signed per-phone entries (T18, open question Q6).

The owner expected the opposite (EPIC-4 [L29](../../odd/tasks/epic-4-walking-skeleton.md#l29)):

> "I thought we were going to display all gentle-shell active sessions, so the user select which one to work on"

and chose "All sessions on this Mac (Recommended)".

## Decision

- An activated, non-revoked phone may list and open every live Gentle Shell session on the host it paired with. There is no per-workspace allowlist in v1. T7 and T18 are dropped.
- Every method still checks pairing and revocation before dispatch: the device must prove its hardware connection key on each connection ([ADR-0020](0020-device-authentication-and-revocation.md)).
- Every method that changes a session (reply, approval) stays signed by the phone's approval key with per-use biometric or device-credential authentication, and the host verifies the signature, freshness and nonce before anything reaches Gentle Shell (EPIC-4 T39, T41).
- `gentle-remote revoke` (T42) removes a phone; a running `serve` closes its live connections on reload.
- The GRRG v2 per-device workspace field is not used in v1. Pairing keeps writing it empty; it is reserved for optional per-folder limits later.

## Consequences

- Simpler setup: pair, then pick a session. No allow step and no workspace ID scheme before the demo.
- Wider exposure if a paired phone is lost or stolen while unlocked: it can read every live session's transcript on that host. It still cannot reply or approve without the owner's biometric or device credential. The mitigation is `revoke`.
- Optional per-folder limits can be added later as a restriction on top of this default, with their own ADR.
- Changes require owner review and a superseding ADR.
