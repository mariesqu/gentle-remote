# Guidelines for contributors and AI agents

Read the README, [architecture](docs/ARCHITECTURE.md), [roadmap](ROADMAP.md) and [ADRs](docs/adr/README.md) before making changes. See [CONTRIBUTING.md](CONTRIBUTING.md) for build, test and PR expectations.

- Native Rust host. No Node sidecar, VPN, Tailscale, Cloudflare Tunnel or inbound host ports.
- Reuse the Orca relay and mobile transport, the Gentle Shell session feed and the `gentle-remote-bridge` extension. Never duplicate session ownership or state mapping.
- No temporary production architecture. Spike code stays in `spikes/`.
- E2EE is mandatory. Do not write custom cryptographic algorithms; use reviewed libraries.
- Verify upstream source before assuming interfaces. Preserve Gentle Shell permission checks.
- Architectural changes need an ADR and maintainer review.
- Every PR includes tests, security impact and upstream divergence.
- Do not push to upstream repositories (Orca, Gentle Shell) without maintainer approval.
- Never commit secrets, credentials, pairing links or private transcripts.
