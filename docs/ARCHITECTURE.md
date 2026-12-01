# Target architecture
Accepted direction: native Rust host from day one; existing Orca relay server unchanged where feasible; React Native/Expo mobile adapted from Orca. Proposed crate boundaries subject to audit.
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
Host runs inside desktop initially; closing desktop may stop sessions. Headless mode can reuse runtime later. No Node sidecar. Relay sees routing metadata but not plaintext. No arbitrary TCP forwarding.