# Target architecture
Direction: native Rust host from day one (accepted constraint, ADR-0001); existing Orca relay server unchanged where feasible (proposed, gated by EPIC-0B); React Native/Expo mobile reusing Orca transport and pairing with new Gentle screens (proposed, ADR-0008). Crate boundaries subject to EPIC-0B. A token issuer we operate (ES256, JWKS) authorizes relay routing only; it is not part of E2EE trust.
```mermaid
flowchart TD
 M[Gentle Mobile Expo] --> T[Orca mobile transport and pairing]
 T <-->|Encrypted WSS| R[Orca director and relay cells]
 R <-->|Outbound WSS| H[gentle-relay Rust]
 H --> A[gentle-remote authorization and API]
 A --> S[gentle-runtime session actors]
 D[GPUI desktop] --> S
 S --> C[gentle-core state mapping]
 S --> P[pi-rpc]
 P --> G[Gentle Shell]
 S --> B[Snapshots and event publisher]
 B --> D
 B --> A
```
## Crates
- core and pi-rpc: preserve existing domain logic and process lifecycle.
- runtime: extract only missing shared ownership, command dispatcher, session registry, permissions and subscriptions.
- protocol: versioned DTOs, snapshots, events and generated TS/JSON Schema.
- relay: director, cell, framing, secure channel, pairing, reconnect and shutdown.
- remote: device registry, authorization, dispatch and subscription lifecycle.
- app: GPUI settings, device pairing/revocation and local session client.
No GPUI dependency in runtime, protocol or relay. Runtime owns each Pi process once. One actor serializes commands; broadcast processed state rather than clone a competing receiver. Bounded queues and resync for slow clients. Proposed dependencies: tokio, tokio-tungstenite, rustls, reqwest, serde, tokio-util, keyring, secrecy, zeroize, tracing, thiserror, schemars, ts-rs, proptest; confirm compatibility with GPUI executor. Select crypto libraries only after audit.
```mermaid
flowchart LR
 app --> runtime
 app --> remote
 remote --> runtime
 remote --> relay
 remote --> protocol
 runtime --> core
 runtime --> pi_rpc[pi-rpc]
 protocol --> core
```
## Host lifecycle (v1)
The host runs inside the desktop app. This is the v1 deployment, not a temporary design: the runtime crate has no GPUI dependency, so a headless host (post-v1) reuses it unchanged.
- While remote access is active, the host holds an OS power assertion to prevent idle sleep; explicit sleep or lid close still suspends it.
- When the host is unreachable, mobile shows a host-offline state and resyncs on return; no session state is lost.
- Quitting the desktop stops sessions after a confirmation that names connected devices. Auto-update waits for idle sessions or asks.

No Node sidecar. Relay sees routing metadata but not plaintext. No arbitrary TCP forwarding.