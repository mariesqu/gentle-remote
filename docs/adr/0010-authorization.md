# ADR-0010: Capability authorization
Status: Proposed baseline for v1.

## Context
A paired phone can drive an agent that executes code on the host. Earlier drafts listed observer/developer/admin roles without a method mapping.

## Decision
v1 has one capability, `session.operate`, granted per paired device for an allowlist of workspaces. Every method in [PROTOCOL.md](../PROTOCOL.md) checks pairing, revocation and allowlist before dispatch. Remote permission approvals are digest-bound, signed by a user-authentication-bound device key that the host verifies, and cannot create persistent rules. Device management is host-local only.

## Consequences
Finer roles are post-v1 and need a design review and a method × role matrix. Revocation is enforced by the host, never the relay.

Changes require owner review and a superseding ADR.
