# Contributing

Thanks for your interest. Please read [AGENTS.md](AGENTS.md), the [architecture](docs/ARCHITECTURE.md) and the [ADRs](docs/adr/README.md) first, and follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License of contributions
Gentle Remote is MIT licensed ([LICENSE](LICENSE)). By submitting a contribution you agree it is licensed under the same terms and that you have the right to submit it. Sign off your commits (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).

## Security reports
Never open a public issue for a vulnerability. Use [GitHub private vulnerability reporting](https://github.com/mariesqu/gentle-remote/security/advisories/new); see [SECURITY.md](SECURITY.md).

## Build and test
- Rust: use the toolchain pinned in `rust-toolchain.toml`, then `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` and `cargo test --locked --workspace`.
- Node packages: Node 24 and pnpm 12.23.0. In `apps/gentle-mobile` and `packages/gentle-remote-bridge` run `pnpm install --frozen-lockfile`, then `pnpm test` (and `pnpm typecheck` for the mobile app).
- Vendored Orca integrity: `node scripts/vendor/orca.mjs verify`.

The [CI workflow](.github/workflows/ci.yml) runs these on pull requests and pushes to `main`, plus Rust/Orca mobile interop, a Windows compile check and a required RustSec and pnpm dependency audit. See [Testing](docs/TESTING_STRATEGY.md). Android builds, emulator and physical-device tests, the pinned real-relay integration suite and attended runs are separate from CI; a green CI run is not evidence that those passed.

## Pull requests
Work on a focused branch and use the [pull request template](.github/pull_request_template.md). Every PR includes:
- **Tests** for the change and their results.
- **Security impact**: pairing, keys, permissions, relay and wire protocol effects. Never weaken permission checks or E2EE, and do not add custom cryptography.
- **Upstream divergence**: evidence from the pinned upstream (Orca, Gentle Shell) and any divergence from it.
- Updated docs and diagrams. Architectural changes need an ADR and maintainer review.

Feasibility spike code lives only under `spikes/` and does not ship. Do not add temporary production components. Never commit secrets, private keys, pairing links or private transcripts.
