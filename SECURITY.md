# Security
Remote access is privileged administration: a paired phone can drive an agent that executes code on the host. Disabled by default. TLS certificate validation plus authenticated E2EE (v2 only; legacy handshakes rejected). No plaintext relay storage, no secrets in logs, OS-backed key storage, bounded frames, rate limits and replay protection. Remote access cannot be enabled when OS-backed secure storage is unavailable.

## Pairing and revocation
Pairing requires local consent on the host. Revocation is enforced by the host at the E2EE layer, never delegated to the relay: the device key is rejected, live connections close and resume tickets are invalidated.

## Authorization
v1 has one capability, `session.operate`: a paired device may use the v1 methods listed in [PROTOCOL.md](docs/PROTOCOL.md#v1-methods-and-authorization) (the single source of truth) for sessions in its allowlisted workspaces. Device management (pairing, revocation, allowlists) is local to the host only. Finer roles (observer, developer, admin) are post-v1 and need a design review. Never bypass underlying Gentle permissions.

## Remote permission approvals
- Each approval is bound to a digest of the exact request displayed on the phone and expires quickly.
- Each approval is signed over the request digest by a device approval key registered at pairing. On Android the key is hardware-backed (Keystore) and requires user authentication (biometric or passcode) for every use. The host verifies the signature; unlock is therefore enforced by the host, not just the client UI.
- Residual risk: a rooted or compromised phone whose user is coerced into unlocking it can still approve; revocation is the response.
- Remote devices cannot grant persistent "always allow" rules or change permission policy.
- The desktop shows a persistent indicator while a remote device is connected and keeps an audit log of remote actions.

## Reporting
Report vulnerabilities privately to the repository owner. No production security claims before audit, external crypto review and tests.
