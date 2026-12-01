# ADR-0010: Capability authorization
Status: Proposed baseline for v1.

## Context
A paired phone can drive an agent that executes code on the host. Earlier drafts listed observer/developer/admin roles without a method mapping.

## Decision
v1 has one capability, `session.operate`, granted per paired device for an allowlist of workspaces. Every method in [PROTOCOL.md](../PROTOCOL.md) checks pairing, revocation and allowlist before dispatch. Remote permission approvals are digest-bound, signed by a user-authentication-bound device key, verified by the bridge extension (the host only pre-filters), and cannot create persistent rules. The signed fields are defined once in [PROTOCOL.md](../PROTOCOL.md#signed-requests-and-permission-responses). `session.prompt`, `session.steer` and `session.abort` are signed by the same device key with user authentication, so a stolen unlocked phone or modified client cannot drive the agent. Approval keys are registered over the established E2EE v2 channel and activated only after local terminal confirmation showing the key fingerprint. Device management is host-local only.

## Consequences
Validated by EPIC-0B spike 5 (Keystore and approval-key registration). Finer roles are post-v1 and need a design review and a method × role matrix. Revocation is enforced by the host, never the relay.

Changes require owner review and a superseding ADR.
