# Device pairing (conceptual, not wire specification)
```mermaid
sequenceDiagram
 participant H as Host daemon (`gentle-remote pair` in terminal)
 participant R as Relay
 participant M as Mobile
 H->>R: Register and request invite
 H-->>M: QR printed in terminal with host identity and invite
 M->>R: Redeem invite
 R->>H: Route pairing request
 Note over H: Local user confirms in terminal
 H<<->>M: Authenticated key exchange via relay
 Note over H,M: Persist trusted identity in secure storage
 H<<->>M: Encrypted application messages
```
Exact registration and pairing sequence must be verified against upstream.