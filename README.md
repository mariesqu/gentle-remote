# Gentle Remote

**Continue your live [Gentle Shell](https://github.com/Gentleman-Programming/gentle-shell) session from your Android phone.** Watch the session, reply to the agent and approve tool calls with your fingerprint, from anywhere on cellular. Everything between phone and computer is end-to-end encrypted, and it travels through a relay that you host yourself. Nothing listens on your computer, and there is no VPN or tunnel.

Gentle Remote is a native Rust host plus an Android app, built on the [Orca](https://github.com/stablyai/orca) relay and mobile transport.

> **Status: pre-1.0, a working walking skeleton. Android only.**
> Works today: pairing by QR code with local confirmation on the host, a live session view, reconnect while the phone is locked, and replies and approvals signed with a hardware-backed key on the phone.
> Not done yet: the full remote protocol (steer, abort and more), the polished Gentle Mobile v1 app, and release hardening. See the [roadmap](ROADMAP.md).
> The cryptography has had an AI cross-review, not a professional audit. See [SECURITY.md](SECURITY.md).

## Contents
1. [Mental model](#mental-model)
2. [Encryption](#encryption)
3. [Why not just a tunnel?](#why-not-just-a-tunnel)
4. [How to run it](#how-to-run-it)
5. [Repository layout](#repository-layout)
6. [Development](#development)
7. [Documentation](#documentation), [Security](#security), [Credits](#credits), [License](#license)

## Mental model

There are four pieces. **Everyone dials out to the relay; nobody dials in.**

```mermaid
flowchart LR
  subgraph PC["Your computer"]
    GS["Gentle Shell session<br/>+ gentle-remote-bridge extension"]
    H["gentle-remote host (Rust)"]
    GS <-->|"local socket, same user"| H
  end
  subgraph VPS["Your server (self-hosted)"]
    R["Orca relay"]
    I["Token issuer"]
    I -.->|"signing keys"| R
  end
  P["Android phone<br/>Gentle Mobile app"]
  H -->|"outbound WSS"| R
  P -->|"outbound WSS"| R
  P <==>|"end-to-end encrypted"| H
```

| Piece | Where it runs | What it does |
|---|---|---|
| **Gentle Shell + bridge** | Your computer | Your normal terminal session. The `gentle-remote-bridge` extension streams its events and carries approvals. The session stays in the terminal: closing it ends it. |
| **`gentle-remote` host** | Your computer | Native Rust program. Pairs phones, checks who is allowed in, and relays the session to the phone. It never owns the session. |
| **Relay and token issuer** | A server you control | The relay forwards bytes between host and phone. The issuer hands out short-lived routing passes. Neither is part of encryption trust. |
| **Gentle Mobile** | Your Android phone | Shows sessions and signs your replies and approvals with a key in the phone's secure hardware. |

### What the relay can and cannot see
- **Can see:** that a host and a phone are connected, when, and how much traffic. It can also cut the connection (denial of service).
- **Cannot see:** your prompts, the transcript, tool calls or approvals. It forwards ciphertext only.

### Who and what you trust
Four anchors, none of them the relay:
1. **The pairing QR.** It carries the host's public key and fingerprint, so the phone knows which host it is talking to.
2. **The device key in the phone's hardware keystore.** It signs replies and approvals and needs your fingerprint for each use. It cannot be exported.
3. **The signed device registry.** The host keeps a list of approved phones, signed with a key protected by a passphrase. Removing a phone from it revokes that phone.
4. **The host identity.** Pinned on the phone at pairing, so a fake host or relay cannot take its place.

### Session lifecycle
1. **Pair once.** The host prints a QR code, the phone scans it, and you confirm the phone's fingerprint in the terminal.
2. **Watch.** The phone lists your live sessions and follows one.
3. **Reply and approve.** Each request is signed on the phone after a fingerprint check. The host verifies it before anything happens; approvals are checked a second time by the bridge.
4. **Reconnect.** The phone reconnects through the relay by itself, even when locked, and resyncs.
5. **Revoke.** Remove a phone from the registry and it is disconnected within seconds.

More detail and diagrams: [docs/diagrams/README_OVERVIEW.md](docs/diagrams/README_OVERVIEW.md).

## Encryption

End-to-end encryption is mandatory and there is no plaintext mode ([ADR-0009](docs/adr/0009-e2ee.md)).

- **Protocol: E2EE v2 only.** Legacy handshakes are rejected, so a downgrade attempt fails. The scheme is Orca's, ported to Rust and checked against the original byte for byte with cross-language test vectors.
- **Key exchange and cipher.** X25519 key agreement with HSalsa20 (NaCl `box`), then HKDF-SHA256 to derive session keys. Messages are `crypto_secretbox` frames (XSalsa20-Poly1305). Host proofs use Ed25519, HMAC-SHA256 and SHA-256.
- **No custom cryptography.** Only audited library primitives (RustCrypto and dalek crates in the host; libsodium on the phone).
- **Pairing by QR.** The QR holds a single-use invite plus the host public key and fingerprint. The host asks you to confirm in the terminal before trusting anything.
- **Hardware-backed phone key.** At pairing the phone registers a signing key (P-256) in Android's TEE or StrongBox and proves it with Android key attestation. The key requires user authentication (your fingerprint, or the device PIN as a fallback) on every single use; an already unlocked phone is not enough.
- **Signed requests.** Replies and approvals are signed with that key and bound to the exact request, with a short expiry and no replay. An approval allows one request only; there is no "always allow" from the phone.
- **Verified on the host.** The host checks every signature against the signed registry, and a revoked phone is refused at once. Approvals are verified a second time by the bridge before they resolve. Replies are verified by the host only and then written to Gentle Shell's feed inbox, which other processes running as your user can also write, so the boundary for replies is your user account.
- **The relay only forwards ciphertext.** The relay's own login (a short-lived routing pass from your issuer) only decides who may route. It never grants trust in the encrypted channel.
- **Revocation.** `gentle-remote revoke` removes a phone from the signed registry. A running `serve` closes its connection and revokes its relay credential.

Known limits, stated plainly: there is no forward secrecy against theft of the host key (a post-v1 item), and a coerced user or a rooted phone can still approve; revoking the phone is the response. Read the full [threat model](docs/THREAT_MODEL.md) and the [protocol](docs/PROTOCOL.md).

## Why not just a tunnel?

Tailscale, Cloudflare Tunnel, ngrok, a VPN or SSH port forwarding can also reach your machine from a phone. They solve a different problem: *network access to a computer*. Gentle Remote solves *continuing one agent session safely*.

| | Tunnel / VPN / SSH forward | Gentle Remote |
|---|---|---|
| Inbound port or listener on your machine | Often, or a tunnel daemon | **None**, by design ([ADR-0012](docs/adr/0012-outbound-only.md)) |
| VPN or client software on the phone | Usually yes | **No**, just the app |
| Behind CGNAT or carrier networks | Depends on the product | **Yes**, both sides dial out |
| Who can read the traffic | The tunnel provider may terminate TLS | **Only host and phone**; the relay sees ciphertext |
| What a paired phone can do | Reach a network or a shell | **Operate Gentle Shell sessions**, nothing else |
| Authorization | Network-level access | **Per device**, plus **per-action fingerprint** for replies and approvals |
| What you get | A second shell or a remote screen | **The same live session** you already have open |
| Third-party account | Usually | **None**, you host the relay |

In short:
- **Smaller blast radius.** A tunnel gives whoever can use it network access to your machine, typically a shell or a port. Here a paired device may do only a few signed things in your Gentle Shell sessions.
- **Nothing to open.** No port forwarding, no firewall changes, no VPN app.
- **Provider-blind.** With a tunnel you trust the provider with your traffic. Here the relay is yours and still sees nothing.

Fair trade-offs:
- **You run a relay** (a small server with a domain name and TLS) and a token issuer.
- **Android only** for now.
- **Gentle Shell specific.** It is not a general remote terminal or remote desktop.
- **Pre-1.0.** It is a young project with a young crypto review.

## How to run it

You need, on your computer: Gentle Shell, [Rust](https://rustup.rs) (the toolchain is pinned in `rust-toolchain.toml`), and Node 24 with pnpm (CONTRIBUTING pins pnpm 12.23.0). To build the app you also need a JDK and the Android SDK with the NDK and CMake. For the relay you need a Linux server with Docker Compose v2, a domain name and a TLS front end (see the relay guide).

Placeholders such as `relay.example.com` and `<...>` are yours to fill in. Each step links to its guide for the full detail.

1. **Deploy the relay.** Follow [deploy/relay-docker/README.md](deploy/relay-docker/README.md). Create the private settings file, then run:
   ```sh
   bash deploy/relay-docker/deploy.sh --settings "$HOME/.config/gentle-relay/relay-settings" --check
   bash deploy/relay-docker/deploy.sh --settings "$HOME/.config/gentle-relay/relay-settings" deploy
   ```
   For a dedicated host without Traefik, see [deploy/relay/](deploy/relay/README.md). Your relay origin is then `https://relay.example.com`.

2. **Get a relay token.** The host needs a routing pass from your issuer. The simple path is a token file kept fresh by a small loop, described in [docs/runbooks/serve.md](docs/runbooks/serve.md). The host can also fetch its own passes from the issuer ([mint-key](docs/runbooks/mint-key.md), [issuer-mint](docs/runbooks/issuer-mint.md)), but that is still being wired into `serve` and `pair`.

3. **Build the host.**
   ```sh
   cargo install --locked --path crates/host
   ```
   This builds a release binary and installs it as `gentle-remote` in `~/.cargo/bin`, which rustup puts on your `PATH`; the commands below assume that. (Or build with `cargo build --release --locked -p gentle-remote-host` and call `target/release/gentle-remote` instead.) Then create the host's trust files once, with a passphrase for the registry signing key ([docs/runbooks/pair.md](docs/runbooks/pair.md)):
   ```sh
   gentle-remote init --identity-file '<host-identity-file>' --signer-file '<registry-signer-file>' --registry-file '<approved-device-registry>'
   ```
   Back up these files. Losing the signer or the registry means pairing every phone again.

4. **Install the bridge into Gentle Shell.** Start each session with the extension loaded ([serve runbook](docs/runbooks/serve.md)):
   ```sh
   GENTLE_PI_AGENT_HOME=~/.gentle-shell/agent gentle-shell -e <repo>/packages/gentle-remote-bridge/src/extension.ts
   ```
   `<repo>` is your checkout of this repository. A session without the bridge is not listed. **To approve tool calls from the phone**, Gentle Shell also needs a small hook that is proposed upstream but not merged yet. Apply [integrations/gentle-shell/remote-decision-hook.patch](integrations/gentle-shell/README.md) and set the two environment variables described there. Without the patch, pairing, the live view and replies still work.

5. **Build or install the Android app.** See [apps/gentle-mobile/README.md](apps/gentle-mobile/README.md). From `apps/gentle-mobile`:
   ```sh
   pnpm install --frozen-lockfile
   npx expo prebuild --platform android
   (cd android && ./gradlew assembleDebug -PreactNativeArchitectures=arm64-v8a)
   ```
   This builds a debug development client. There is no store release yet.

6. **Pair by QR.** On your computer, run `pair` and scan the QR code with the app ([docs/runbooks/pair.md](docs/runbooks/pair.md)):
   ```sh
   gentle-remote pair \
     --identity-file '<host-identity-file>' \
     --signer-file '<registry-signer-file>' \
     --registry-file '<approved-device-registry>' \
     --relay-origin 'https://relay.example.com' \
     --relay-token-file '<private-token-file>' \
     --app-package '<android-package>' \
     --app-cert-sha256 '<64-hex-signing-certificate-digest>'
   ```
   Check the fingerprint on screen, type `yes` to trust the phone and enter the signing passphrase. Do not run `pair` and `serve` at the same time.

7. **Serve.** Keep this running in a terminal ([docs/runbooks/serve.md](docs/runbooks/serve.md)). Add `--allow-phone-input` to let the phone send replies and approvals:
   ```sh
   gentle-remote serve \
     --identity-file '<host-identity-file>' \
     --registry-file '<approved-device-registry>' \
     --relay-origin 'https://relay.example.com' \
     --relay-token-file '<private-token-file>' \
     --agent-dir '<gentle-shell-agent-dir>' \
     --allow-phone-input
   ```

8. **Reconnect and revoke.**
   - The phone reconnects by itself, even while locked; the attended test is in [docs/runbooks/reconnect.md](docs/runbooks/reconnect.md).
   - To list and remove phones ([docs/runbooks/revoke.md](docs/runbooks/revoke.md)):
     ```sh
     gentle-remote revoke --registry-file '<approved-device-registry>' --list
     gentle-remote revoke --registry-file '<approved-device-registry>' --signer-file '<registry-signer-file>' '<selector>'
     ```

To record the demo, see [scripts/demo/README.md](scripts/demo/README.md).

## Repository layout

| Path | What is there |
|---|---|
| `crates/` | The Rust host (`gentle-remote`) and its libraries: protocol, relay, E2EE, pairing, registry, revocation, issuer and more |
| `apps/gentle-mobile/` | The Android app (Expo development client) |
| `packages/gentle-remote-bridge/` | The Gentle Shell extension that streams a session and carries signed approvals |
| `integrations/gentle-shell/` | The proposed Gentle Shell patch for phone approvals |
| `deploy/` | Relay deployment: Docker behind Traefik, and Ubuntu with Caddy |
| `docs/` | Vision, architecture, protocol, threat model, ADRs, runbooks and diagrams |
| `scripts/demo/` | Scripts to record a demo |
| `spikes/` | Feasibility experiments, kept out of production code |
| `vendor/` | Vendored Orca code, with an integrity check |

## Development

Commands from [CONTRIBUTING.md](CONTRIBUTING.md):

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

For Node packages, run these in `apps/gentle-mobile` and in `packages/gentle-remote-bridge` (`pnpm typecheck` applies to the mobile app):

```sh
pnpm install --frozen-lockfile
pnpm test
```

Vendored Orca integrity: `node scripts/vendor/orca.mjs verify`. For what is tested and what is not, see [docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md). Read [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## Documentation
- [docs/VISION.md](docs/VISION.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/PROTOCOL.md](docs/PROTOCOL.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md)
- [docs/UPSTREAM_AUDIT.md](docs/UPSTREAM_AUDIT.md), [docs/UPSTREAM_STRATEGY.md](docs/UPSTREAM_STRATEGY.md)
- [docs/diagrams/README_OVERVIEW.md](docs/diagrams/README_OVERVIEW.md), [docs/diagrams/DEVICE_PAIRING.md](docs/diagrams/DEVICE_PAIRING.md), [docs/diagrams/SESSION_LIFECYCLE.md](docs/diagrams/SESSION_LIFECYCLE.md), [docs/diagrams/RECONNECTION.md](docs/diagrams/RECONNECTION.md)
- [ROADMAP.md](ROADMAP.md), [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md), [docs/adr/README.md](docs/adr/README.md)

## Security
Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/mariesqu/gentle-remote/security/advisories/new), never in public issues. See [SECURITY.md](SECURITY.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Credits
- [Orca](https://github.com/stablyai/orca) (MIT, © Lovecast Inc.): relay and mobile transport, E2EE and pairing modules.
- [Gentle Shell](https://github.com/Gentleman-Programming/gentle-shell) by Alan and [Gentleman Programming](https://github.com/Gentleman-Programming).

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full attribution and dependency licences.

## License
[MIT](LICENSE), © 2026 Mario Esquivel.
