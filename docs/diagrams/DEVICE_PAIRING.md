# Device pairing (conceptual, not wire specification)
```mermaid
sequenceDiagram
 participant H as Native host
 participant R as Relay
 participant M as Mobile
 H->>R: Register and request invite
 H-->>M: QR with host identity and invite
 M->>R: Redeem invite
 R->>H: Route pairing request
 Note over H: Local user confirms
 H<<->>M: Authenticated key exchange via relay
 Note over H,M: Persist trusted identity in secure storage
 H<<->>M: Encrypted application messages
```
Exact registration and pairing sequence must be verified against upstream.