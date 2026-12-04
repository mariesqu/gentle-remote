# Threat model
Assets: source, prompts, credentials, agent control, session state, device keys, host identity key and the relay token signing key. Boundaries: mobile, untrusted network/relay, token issuer, native host daemon, local same-user channel (feed and extension), local agent tools. Relay can observe metadata and deny service.

| Threat | Mitigation |
|---|---|
| Malicious relay/MITM | authenticated E2EE v2, pinned host identity from QR |
| Protocol downgrade to legacy E2EE | v2 only; legacy handshakes rejected and tested |
| Compromised or misconfigured token issuer | issuer only grants relay routing, never E2EE trust; host identity pinned independently; signing key in secure storage with rotation procedure (EPIC-2) |
| Stolen or shoulder-surfed invitation QR | expiry, single use, local host confirmation before trust is persisted |
| Stolen locked phone | OS secure storage, screen lock plus user authentication on the device key, host-side revocation |
| Modified client registering a software or non-authentication-bound key | mandatory Android key attestation at registration, verified by the host: full chain to pinned Google roots with revocation list, host-issued challenge, TEE or StrongBox security levels, per-use user authentication (timeout 0), purpose SIGN, EC P-256, attested Gentle Mobile app id and signing certificate; fails closed ([PROTOCOL.md](PROTOCOL.md#approval-key-registration)); terminal confirmation shows fingerprint and attested level. Residual risk: compromised TEE, or rooted device with leaked attestation keys |
| Stolen unlocked phone or modified client approving tool calls or sending prompts, steer or abort | approvals and `session.prompt`/`steer`/`abort` signed by a hardware key that requires user authentication on the device key for each use (the screen lock alone is not the control), verified by the bridge extension (host pre-filters), digest-bound approvals with short expiry and host-issued nonce, no remote "always allow", Gentle Shell status-line indicator and audit log. Residual risk: coerced user or rooted phone; revocation is the response |
| Revoked device reusing a resume ticket | revocation invalidates tickets and closes live connections at the host |
| Replay/duplicate command | authenticated counters, idempotency keys scoped to device and session |
| Concurrent approvals (terminal and phone) | atomic one-time resolution in the bridge extension |
| Malicious payload | strict schemas, size limits, fuzzing |
| Slow client/DoS | bounded queues, backpressure, rate limits, resync |
| Prompt/tool misuse | existing Gentle permissions, workspace allowlist |
| Secret leakage | DTO allowlists, log redaction, no plaintext relay storage |
| Terminal closed, Gentle Shell exits or Mac sleeps mid-session | closing the terminal ends the session and mobile shows ended/offline; only the persisted Pi session file survives; on sleep mobile shows host-offline, a power assertion is held while a phone is connected |
| Other same-user process drives a session via the feed inbox | accepted residual risk (the inbox cannot be disabled from an extension; EPIC-0B spike 4): it already has the user's privileges; host and extension verify the same-user channel (per-session unix socket, directory 0700, socket 0600); feed inbox enforces owner check, 16 KiB, 60 s expiry; remote indicator and audit log cover remote actions only |
| Same-user process (including one started by the agent's own tools) approves a permission prompt through the local bridge channel | the bridge extension verifies the device approval signature and request digest itself and trusts no local peer; approval-key registry protected against same-user tampering by design B ([ADR-0010](adr/0010-authorization.md)): a hash-chained registry whose every change is signed by a Secure Enclave key with user presence, a host-anchored head digest and counter (missing, mismatched or rolled-back registry fails closed), the head fingerprint printed in the terminal, terminal confirmation of each new approval key, and a phone-side pin of the head digest and counter ([M2 gate](../spikes/README.md#m2-gate-canonical-definition), closed 2026-12-04, EPIC-0B spike 4). The spike's bridge accepted `permission.resolve` from any same-uid client and broadcast its nonce, so the production bridge must verify signatures and broadcast no approval-capable value |
| Compromise of the host identity key with recorded relay traffic | accepted residual risk (owner, 2026-12-02): E2EE v2 has no forward secrecy against host-key compromise (session key = DH(client ephemeral, host static)); recorded sessions can be decrypted and the host impersonated to paired phones. Fix needs a wire change (ephemeral host key, new handshake version), post-v1. Mitigations: host key in OS-backed storage, rotation procedure, device-key proofs rather than bearer tokens |
| Wipe of the registry, key blob or anchor by a same-user process | fail closed: registry missing or mismatched with the anchor means all devices unpaired and re-pairing needs terminal confirmation plus presence. Residual: denial of service |
| Wipe followed by a consistent rogue re-setup of the registry (attacker's own Secure Enclave key, chain and anchor) | undetected by the host itself (locally identical to a first setup; no Secure Enclave attestation on macOS, EPIC-0B spike 4 T9); caught only by the phone pin of the head digest and counter (a new chain does not contain the pinned record, so paired phones refuse the host, [PROTOCOL.md](PROTOCOL.md#registry-head-and-phone-pin)) or by the operator comparing the terminal fingerprint (T9b). Residual: a phone that was never paired, or an operator who does not check |
| Compromised terminal, or owner clicks through the presence prompt (it does not say what is signed) | residual risk: an attacker who controls the terminal or induces a presence approval can sign a registry change; every change needs Touch ID or the Mac password, is printed as a head fingerprint, and moves the phone pins, which refuse any head that does not extend them via valid signatures |
| Stale or concurrent socket clients and sessions in one agentDir | per-session socket (0700 directory, 0600 socket, owner and symlink checks), per-session pending permissions, epoch checks refuse stale commands |
| Secure storage unavailable (e.g. Linux without secret service) | remote cannot be enabled |

## Relay and issuer visibility
The relay sees: host and device routing identifiers, token claims (`sub`, `prof`, `relayHostId`, `exp`, optional org), connection times, frame sizes and timing. It cannot read or forge application messages. The issuer can mint routing tokens but cannot impersonate the host to a paired device. Exact claim handling is confirmed in EPIC-0B.

## Push notifications (post-v1)
When added, pushes are content-free wake signals only; all content is fetched over E2EE. APNs and FCM are treated as metadata observers.

Residual risks: compromised endpoint, traffic metadata, availability and agent misuse. Issuer signing-key rotation is specified in EPIC-2 and host identity key rotation in EPIC-3; both are reviewed before release.
