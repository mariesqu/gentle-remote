# Threat model
Assets: source, prompts, credentials, agent control, session state and device keys. Boundaries: mobile, untrusted network/relay, native host, local agent tools. Relay can observe metadata and deny service.
| Threat | Mitigation |
|---|---|
| Malicious relay/MITM | authenticated E2EE, host identity verification |
| Stolen invitation | expiry, single use, host confirmation |
| Stolen phone | secure storage, revocation, scoped access |
| Replay/duplicate command | authenticated counters, request deduplication |
| Concurrent approvals | atomic one-time resolution |
| Malicious payload | strict schemas, limits, fuzzing |
| Slow client/DoS | bounded queues, backpressure, rate limits |
| Prompt/tool misuse | existing permissions, explicit workspace scope |
| Secret leakage | DTO allowlists, log redaction, no plaintext relay storage |
Residual risks: compromised endpoint, traffic metadata, availability and agent misuse. Audit protocol downgrade and key rotation before release.