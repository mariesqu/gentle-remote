# Security
Remote access is privileged administration: a paired phone can drive an agent that executes code on the host. Disabled by default. TLS certificate validation plus authenticated E2EE (v2 only; legacy handshakes rejected). No plaintext relay storage, no secrets in logs, OS-backed key storage, bounded frames, rate limits and replay protection. Remote access cannot be enabled when OS-backed secure storage is unavailable.

## Pairing and revocation
Pairing requires local consent on the host. Revocation is enforced by the host at the E2EE layer, never delegated to the relay: the device key is rejected, live connections close and resume tickets are invalidated.

## Authorization
v1 has one capability, `session.operate`: a paired device may use the v1 methods listed in [PROTOCOL.md](docs/PROTOCOL.md#v1-methods-and-authorization) (the single source of truth) for sessions in its allowlisted workspaces. Device management (pairing, revocation, allowlists) is local to the host only. Finer roles (observer, developer, admin) are post-v1 and need a design review. Never bypass underlying Gentle permissions.

## Local trust boundary
The host daemon and the `gentle-remote-bridge` extension talk over a same-user local channel and verify the peer is the same OS user. Anything running as the same OS user can already drive a Gentle Shell session through the gentle-desktop-feed inbox; this is accepted residual risk. Resolving a permission prompt is not something a same-user process can do today, so the local channel must not add it: the `gentle-remote-bridge` extension verifies every approval's device signature and request digest, and the signature of every remote prompt, steer and abort, itself, against the paired devices' approval public keys, and never trusts the host daemon or any local peer to have done so. Protecting the approval-key registry from same-user tampering (for example a macOS Keychain item restricted to the signed `gentle-remote` binary, or terminal confirmation of each new approval key) is a required decision of EPIC-0B spike 4 (if no adequate mechanism exists, remote approvals and signed commands fall back to terminal-only, with owner sign-off) (bridge spike); EPIC-1 M2 cannot start until the decision is recorded ([IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md#epic-0b--feasibility-spikes-and-gono-go-10d)). Closing the terminal ends the session; nothing beyond the persisted Pi session file is preserved.

## Remote permission approvals
- Each approval is bound to a digest of the exact request displayed on the phone and expires quickly.
- Each approval is signed by a device approval key registered at pairing; the signed fields are defined once in [PROTOCOL.md](docs/PROTOCOL.md#signed-requests-and-permission-responses). On Android the key is hardware-backed (Keystore) and requires user authentication on the device key (biometric or passcode) for every use. This is distinct from the phone's screen lock, which is a weaker check and is not the control. The bridge extension verifies the signature (the host only pre-filters), so user authentication is enforced by the host side and not just the client UI.
- `session.prompt`, `session.steer` and `session.abort` are signed with the same device key and require the same user authentication, so a stolen unlocked phone or a modified client cannot drive the agent.
- Approval-key registration at pairing: the key is registered at the application layer as the first message over the freshly established E2EE v2 channel (the Orca pairing wire is unchanged), and the host activates the device only after local terminal confirmation that also shows the approval-key fingerprint. If Android cannot create a user-authentication-bound Keystore key, v1 ships without remote approvals or remote prompts (read-only plus "act in terminal"), which requires owner sign-off.
- Residual risk: a rooted or compromised phone, or a user coerced into authenticating, can still approve or prompt; revocation is the response.
- Remote devices cannot grant persistent "always allow" rules or change permission policy.
- The Gentle Shell status line (via the extension) shows a persistent indicator while a remote device is connected, and the host keeps an audit log of remote actions.

## Reporting
Report vulnerabilities privately to the repository owner. No production security claims before audit, external crypto review and tests.
