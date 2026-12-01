# Threat model
Assets: source, prompts, credentials, agent control, session state, device keys, host identity key and the relay token signing key. Boundaries: mobile, untrusted network/relay, token issuer, native host daemon, local same-user channel (feed and extension), local agent tools. Relay can observe metadata and deny service.

| Threat | Mitigation |
|---|---|
| Malicious relay/MITM | authenticated E2EE v2, pinned host identity from QR |
| Protocol downgrade to legacy E2EE | v2 only; legacy handshakes rejected and tested |
| Compromised or misconfigured token issuer | issuer only grants relay routing, never E2EE trust; host identity pinned independently; signing key in secure storage with rotation procedure (EPIC-2) |
| Stolen or shoulder-surfed invitation QR | expiry, single use, local host confirmation before trust is persisted |
| Stolen locked phone | OS secure storage, screen lock plus user authentication on the device key, host-side revocation |
| Stolen unlocked phone or modified client approving tool calls or sending prompts, steer or abort | approvals and `session.prompt`/`steer`/`abort` signed by a hardware key that requires user authentication on the device key for each use (the screen lock alone is not the control), verified by the bridge extension (host pre-filters), digest-bound approvals with short expiry and host-issued nonce, no remote "always allow", Gentle Shell status-line indicator and audit log. Residual risk: coerced user or rooted phone; revocation is the response |
| Revoked device reusing a resume ticket | revocation invalidates tickets and closes live connections at the host |
| Replay/duplicate command | authenticated counters, idempotency keys scoped to device and session |
| Concurrent approvals (terminal and phone) | atomic one-time resolution in the bridge extension |
| Malicious payload | strict schemas, size limits, fuzzing |
| Slow client/DoS | bounded queues, backpressure, rate limits, resync |
| Prompt/tool misuse | existing Gentle permissions, workspace allowlist |
| Secret leakage | DTO allowlists, log redaction, no plaintext relay storage |
| Terminal closed, Gentle Shell exits or Mac sleeps mid-session | closing the terminal ends the session and mobile shows ended/offline; only the persisted Pi session file survives; on sleep mobile shows host-offline, a power assertion is held while a phone is connected |
| Other same-user process drives a session via the feed inbox | accepted residual risk: it already has the user's privileges; host and extension verify the same-user channel (0600 files or socket); feed inbox enforces owner check, 16 KiB, 60 s expiry; remote indicator and audit log cover remote actions only |
| Same-user process (including one started by the agent's own tools) approves a permission prompt through the local bridge channel | the bridge extension verifies the device approval signature and request digest itself and trusts no local peer; approval-key registry protected against same-user tampering (mechanism chosen in EPIC-0B spike 4; EPIC-1 M2 cannot start until it is recorded) |
| Secure storage unavailable (e.g. Linux without secret service) | remote cannot be enabled |

## Relay and issuer visibility
The relay sees: host and device routing identifiers, token claims (`sub`, `prof`, `relayHostId`, `exp`, optional org), connection times, frame sizes and timing. It cannot read or forge application messages. The issuer can mint routing tokens but cannot impersonate the host to a paired device. Exact claim handling is confirmed in EPIC-0B.

## Push notifications (post-v1)
When added, pushes are content-free wake signals only; all content is fetched over E2EE. APNs and FCM are treated as metadata observers.

Residual risks: compromised endpoint, traffic metadata, availability and agent misuse. Issuer signing-key rotation is specified in EPIC-2 and host identity key rotation in EPIC-3; both are reviewed before release.
