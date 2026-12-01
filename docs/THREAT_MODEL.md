# Threat model
Assets: source, prompts, credentials, agent control, session state, device keys, host identity key and the relay token signing key. Boundaries: mobile, untrusted network/relay, token issuer, native host, local agent tools. Relay can observe metadata and deny service.

| Threat | Mitigation |
|---|---|
| Malicious relay/MITM | authenticated E2EE v2, pinned host identity from QR |
| Protocol downgrade to legacy E2EE | v2 only; legacy handshakes rejected and tested |
| Compromised or misconfigured token issuer | issuer only grants relay routing, never E2EE trust; host identity pinned independently; signing key in secure storage with rotation procedure (EPIC-2) |
| Stolen or shoulder-surfed invitation QR | expiry, single use, local host confirmation before trust is persisted |
| Stolen locked phone | OS secure storage, device-unlock gating, host-side revocation |
| Stolen unlocked phone or modified client approving tool calls | approvals signed by a user-authentication-bound hardware key and verified by the host, digest-bound approvals with short expiry, no remote "always allow", desktop indicator and audit log |
| Revoked device reusing a resume ticket | revocation invalidates tickets and closes live connections at the host |
| Replay/duplicate command | authenticated counters, idempotency keys scoped to device and session |
| Concurrent approvals (desktop and phone) | atomic one-time resolution in the runtime |
| Malicious payload | strict schemas, size limits, fuzzing |
| Slow client/DoS | bounded queues, backpressure, rate limits, resync |
| Prompt/tool misuse | existing Gentle permissions, workspace allowlist |
| Secret leakage | DTO allowlists, log redaction, no plaintext relay storage |
| Host sleeps or quits mid-session | host-offline state on mobile, power assertion while remote is active, no lost state |
| Secure storage unavailable (e.g. Linux without secret service) | remote cannot be enabled |

## Relay and issuer visibility
The relay sees: host and device routing identifiers, token claims (`sub`, `prof`, `relayHostId`, optional org), connection times, frame sizes and timing. It cannot read or forge application messages. The issuer can mint routing tokens but cannot impersonate the host to a paired device. Exact claim handling is confirmed in EPIC-0B.

## Push notifications (post-v1)
When added, pushes are content-free wake signals only; all content is fetched over E2EE. APNs and FCM are treated as metadata observers.

Residual risks: compromised endpoint, traffic metadata, availability and agent misuse. Issuer signing-key rotation is specified in EPIC-2 and host identity key rotation in EPIC-3; both are reviewed before release.
