# Overview diagrams (conceptual, not wire specification)

Companion to the [README](../../README.md). For the exact wire format see [PROTOCOL.md](../PROTOCOL.md); for the exact crate layout see [ARCHITECTURE.md](../ARCHITECTURE.md).

## Who dials whom
The host and the phone both open outbound connections to the relay. The relay splices them. The host never accepts an inbound connection ([ADR-0012](../adr/0012-outbound-only.md)). The relay's own sign-in uses short-lived passes from your token issuer; the issuer authorizes routing only and is not part of encryption trust ([ADR-0002](../adr/0002-reuse-orca-relay.md)).

```mermaid
flowchart TD
  subgraph PC["Your computer (one OS user)"]
    GS["Gentle Shell session"]
    B["gentle-remote-bridge extension"]
    H["gentle-remote host"]
    GS --- B
    B <-->|"local socket + shared-secret handshake"| H
  end
  R["Self-hosted Orca relay"]
  I["Token issuer"]
  P["Gentle Mobile (Android)"]
  H -->|"outbound WSS"| R
  P -->|"outbound WSS"| R
  I -.->|"JWKS (internal)"| R
  H -. "relay pass" .- I
  P <==>|"E2EE v2 over the relay"| H
```

The host attaches to sessions that already run in your terminal ([ADR-0015](../adr/0015-attach-to-gentle-shell-cli.md)). It does not start or own them.

## Layers of protection
```mermaid
flowchart LR
  A["Phone action<br/>(reply or approve)"] --> B["Signed by hardware key<br/>after fingerprint"]
  B --> C["Encrypted: E2EE v2"]
  C --> D["Relay forwards ciphertext"]
  D --> E["Host checks signature<br/>against signed registry"]
  E -->|"approval"| F["Bridge checks again<br/>then resolves once"]
  E -->|"reply"| G["Written to the Gentle Shell<br/>feed inbox (host check only)"]
```

Only approvals are verified twice. A reply is verified by the host alone and then written to the Gentle Shell feed inbox, which any process running as your user can also write; see [PROTOCOL](../PROTOCOL.md) and [THREAT_MODEL](../THREAT_MODEL.md).

## Pair once, then use
```mermaid
sequenceDiagram
  participant H as Host (gentle-remote)
  participant R as Relay
  participant P as Phone
  H->>R: Dial out, register
  H-->>P: QR shown in terminal (invite, host key, fingerprint)
  P->>R: Dial out, redeem invite
  R->>H: Route the pairing request
  Note over H: You confirm the phone's key fingerprint in the terminal
  H-->>P: Activation (encrypted)
  Note over P: Phone pins the host identity
  loop Every later visit
    P->>R: Reconnect (hardware-key proof, even when locked)
    P->>H: Watch the session (encrypted)
    P->>H: Signed reply or approval (fingerprint needed)
  end
```

Details: [DEVICE_PAIRING.md](DEVICE_PAIRING.md), [RECONNECTION.md](RECONNECTION.md), [SESSION_LIFECYCLE.md](SESSION_LIFECYCLE.md), and the runbooks [pair](../runbooks/pair.md), [serve](../runbooks/serve.md), [reconnect](../runbooks/reconnect.md) and [revoke](../runbooks/revoke.md).

## What each party can see
| Party | Sees |
|---|---|
| Relay | Who is connected, when, and traffic volume. Never content. |
| Token issuer | Which host asked for a routing pass. Never content. |
| Host and bridge | Everything, plus the signed registry of approved phones. |
| Phone | The sessions it follows, nothing else on your computer. |

Limits and open risks: [THREAT_MODEL.md](../THREAT_MODEL.md).
