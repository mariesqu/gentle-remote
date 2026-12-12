# Gentle Remote

Native Rust remote access and mobile companion for [Gentle Shell](https://github.com/Gentleman-Programming/gentle-shell) (CLI/TUI sessions), built on the [Orca](https://github.com/stablyai/orca) relay. End-to-end encrypted, with no VPN, tunnel or sidecar and no inbound ports on your machine.

## North star
Continue the exact same Gentle Shell terminal session from a trusted phone over cellular, reusing upstream infrastructure and domain logic.

## Status
Pre-1.0 and in active development. A working walking skeleton exists:
- pairing by QR code, with local confirmation on the host;
- live session view on an Android phone;
- reconnect while the phone is locked;
- replies and approvals signed with a hardware-backed key on the phone, checked against its fingerprint;
- self-hosted relay and end-to-end encryption (E2EE v2).

Next: the full remote protocol (prompt, steer, abort, approvals), the Gentle Mobile v1 app, the host CLI and lifecycle, and release hardening. See the [roadmap](ROADMAP.md). Crypto assurance so far is an AI cross-review, not a professional audit; see [SECURITY.md](SECURITY.md).

## How it works
A native Rust host runs next to Gentle Shell and talks to it through the `gentle-remote-bridge` extension over a local socket. The host dials out to a self-hosted Orca relay, so nothing listens on your machine. The phone pairs by scanning a QR code, you confirm the device in the terminal, and from then on every message between phone and host is end-to-end encrypted; the relay only forwards ciphertext. Prompts and permission approvals are signed by a key that never leaves the phone's secure hardware.

Phone approvals need a small hook in Gentle Shell that is proposed upstream but not merged yet: see [integrations/gentle-shell/](integrations/gentle-shell/README.md). To record the demo, see [scripts/demo/](scripts/demo/README.md).

## Documentation
- [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md)
- [docs/VISION.md](docs/VISION.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/PROTOCOL.md](docs/PROTOCOL.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md)
- [docs/UPSTREAM_AUDIT.md](docs/UPSTREAM_AUDIT.md), [docs/UPSTREAM_STRATEGY.md](docs/UPSTREAM_STRATEGY.md)
- [docs/diagrams/DEVICE_PAIRING.md](docs/diagrams/DEVICE_PAIRING.md), [docs/diagrams/SESSION_LIFECYCLE.md](docs/diagrams/SESSION_LIFECYCLE.md), [docs/diagrams/RECONNECTION.md](docs/diagrams/RECONNECTION.md)
- [ROADMAP.md](ROADMAP.md), [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md), [docs/adr/README.md](docs/adr/README.md)

## Credits
- [Orca](https://github.com/stablyai/orca) (MIT, © Lovecast Inc.): relay and mobile transport, E2EE and pairing modules.
- [Gentle Shell](https://github.com/Gentleman-Programming/gentle-shell) by Alan and [Gentleman Programming](https://github.com/Gentleman-Programming).

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full attribution and dependency licences.

## License
[MIT](LICENSE), © 2026 Mario Esquivel.

## Security
Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/mariesqu/gentle-remote/security/advisories/new), never in public issues. See [SECURITY.md](SECURITY.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
