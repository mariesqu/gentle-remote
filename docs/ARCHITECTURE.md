# Target architecture
Direction: native Rust host daemon from day one (accepted constraint, ADR-0001) that attaches to running Gentle Shell CLI (terminal/TUI) sessions (ADR-0015); existing Orca relay server unchanged (ADR-0002, accepted after EPIC-0B spike 1); React Native/Expo mobile reusing Orca transport and pairing with new Gentle screens (ADR-0008, accepted after spike 5). Crate boundaries are settled by EPIC-0B (listed below). A Linux-only token issuer we operate (ES256, JWKS) authorizes relay routing only; it is not part of E2EE trust. Gentle Shell Desktop is not a walking-skeleton dependency.
```mermaid
flowchart TD
 M[Gentle Mobile Expo] --> T[Orca mobile transport and pairing]
 T <-->|Encrypted WSS| R[Orca director and relay cells]
 H[gentle-remote host daemon, Rust] -->|Outbound WSS| R
 H -->|Local same-user channel| X[gentle-remote-bridge extension]
 H -->|Snapshot read, inbox write, outbox read| F[gentle-desktop-feed snapshot and inbox]
 X --- S[Gentle Shell TUI session]
 F --- S
```
The host daemon, the `gentle-remote-bridge` extension, `gentle-desktop-feed` and the Gentle Shell TUI session all run on one machine under one OS user. `gentle-remote-bridge` is our own Gentle Shell/Pi extension package, loaded inside each running Gentle Shell TUI session: it streams ordered session events with revisions and carries remote approvals. The existing gentle-desktop-feed extension (a Gentle Shell component, despite its name) provides the snapshot and the action inbox (prompt, steer, abort, questions). The local host–bridge channel from [ADR-0015](adr/0015-attach-to-gentle-shell-cli.md) uses the implemented, mandatory [ADR-0018 shared-secret handshake](adr/0018-local-channel-handshake.md) on native macOS, Linux and Windows: both ends prove knowledge of a fresh per-session secret before the bridge hello. macOS and Linux use per-session Unix sockets with directory/socket ownership and mode checks (0700/0600) and retain the OS peer-UID check. The Windows named-pipe transport (W4/W5) is planned and not yet built. Once built, it will stay off by default until the W8 run on real Windows hardware passes, verifying remote-client rejection and user-only secret-file access. The planned transport has no OS peer-identity check: any local user could attempt to connect to the pipe, and a same-user process could read the secret and impersonate a local peer. The handshake grants no application authorization. The bridge verifies device signatures itself and needs a permission hook carried on a local gentle-shell branch.

**Session sources.** The walking skeleton uses `gentle-remote-bridge` for CLI-started sessions. Later, T36 adds a read-only source for Desktop-started sessions: a Rust host adapter to Gentle Shell Desktop’s local session-server socket, not its remote listeners. Both sources use the same revision/epoch DTO contract, device and workspace authorization, self-hosted Orca relay and E2EE v2 ([ADR-0022](adr/0022-reuse-gentle-shell-remote.md)).

Glossary: `gentle-remote` is the Rust host daemon and CLI; `shell-client` is the Rust crate that talks to the feed and the extension; `gentle-remote-bridge` is our Gentle Shell extension; "bridge" alone means the extension. "Terminal fingerprint" (printed by the host), "operator's kept fingerprint" (the operator's copy) and "phone pin" (stored on the phone) are defined once in [PROTOCOL.md](PROTOCOL.md#registry-head-and-phone-pin).

## Crates
- protocol: versioned DTOs, snapshots, events and generated TS/JSON Schema.
- relay: director, cell, framing, secure channel, pairing, reconnect and shutdown.
- remote: device registry, authorization, dispatch and subscription lifecycle.
- shell-client: feed client (snapshot, inbox, outbox) and client of the bridge extension channel.
- `crates/host`: the `gentle-remote` host CLI. The first `pair` slice prints a terminal offer and attaches outbound to the relay; it does not grant device trust.

No GPUI in the host. No session ownership in the Rust host: CLI sessions remain with their Gentle Shell processes, and Desktop sessions remain with the Desktop server. Bounded queues and resync for slow clients. Proposed dependencies: tokio, tokio-tungstenite, rustls, reqwest, serde, tokio-util, keyring, secrecy, zeroize, tracing, thiserror, schemars, ts-rs, proptest. Select crypto libraries only after audit.
```mermaid
flowchart LR
 host_bin[host binary] --> remote
 host_bin --> shell_client[shell-client]
 remote --> relay
 remote --> protocol
 shell_client --> protocol
```
## Host lifecycle (v1)
The host is a user-level daemon on the same machine and OS user as the Gentle Shell sessions. This is the v1 deployment, not a temporary design.
- A session lives in its terminal. Closing the terminal (or Gentle Shell exiting) ends the session; the phone shows it as ended/offline. Only the persisted Pi session file survives.
- Multiple terminal sessions are listed; each is attached independently.
- While a phone is connected, the daemon holds a macOS power assertion to prevent idle sleep; explicit sleep or lid close still suspends it.
- When the host is unreachable (daemon stopped, Mac asleep), mobile shows a host-offline state and resyncs on return.
- Opt-in launchd autostart; `gentle-remote` CLI manages enable, pairing, devices and allowlists (EPIC-7).

The extension runs inside the already-running Gentle Shell process, so it is not a Node sidecar (ADR-0001). Relay sees routing metadata but not plaintext. No arbitrary TCP forwarding.
