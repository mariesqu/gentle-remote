# Testing

Use golden wire fixtures from pinned Orca TypeScript, cross-language encryption vectors, and Rust integration tests. Exercise pairing, registration, encrypted RPC, legacy-handshake refusal, revocation, permission approvals, relay limits, loss and reconnect, malformed frames, replay, and session shutdown. Test Gentle Shell compatibility separately against the pinned version and a real TUI session. In-memory transport is test infrastructure only. Failed critical tests or unresolved high-risk findings block release.

## GitHub Actions

[CI](../.github/workflows/ci.yml) runs on pull requests and pushes to `main`. It cancels superseded runs on the same ref and needs only read access to repository contents.

| Job | Runner | Checks | Estimated runner minutes |
| --- | --- | --- | ---: |
| `rust` | Ubuntu | Rust from `rust-toolchain.toml`, Cargo downloads cached by `Cargo.lock`; fmt, clippy, workspace tests (including the real Node bridge with Node 24 required) | 3–6 |
| `interop` | Ubuntu | Node 24 and pnpm 12.23.0; frozen, scripts-disabled harness install via `prepare-orca.sh`; opt-in Orca mobile/Rust interoperability test | 2–4 |
| `vendor-verify` | Ubuntu | `node scripts/vendor/orca.mjs verify` checks the vendored path set and manifest hashes without fetching Orca | 1 |
| `mobile` | Ubuntu | Node 24 and pnpm 12.23.0; frozen install, Node tests, Keystore verifier fixtures and typecheck; no Android build or emulator | 1–3 |
| `windows` | Windows | Compile-only check for the allowlist below | 2–4 |

Budget roughly **9–18 runner minutes per run** across parallel jobs (not wall-clock time or billed minutes; Windows has a billing multiplier). These are estimates until the first hosted runs. No macOS runners are used.

The vendor job wires the integrity portion of EPIC-4 T28. It does not independently compare a self-consistent snapshot and manifest against upstream Git blobs; that requires a separate provenance check against a provisioned read-only upstream source, as described in [ADR-0021](adr/0021-orca-module-reuse.md).

### Windows compile check

W6 checks these packages, each prefixed with `gentle-remote-`: `e2ee`, `host-identity`, `host-signer`, `phone-pin`, `protocol`, and `registry`. The allowlist is based on `cargo metadata --format-version 1 --filter-platform x86_64-pc-windows-msvc` and a cross-check of the selected default build targets. It excludes:

- The packages whose default build dependency graph reaches `aws-lc-sys`: `attestation`, `host-trust`, `pairing`, `registration`, `registry-writer`, `relay`, and `revocation`. The Windows SDK headers needed by `aws-lc-sys` block the development Mac cross-check; this CI job deliberately does not claim coverage of those packages.
- `shell-client` (still Unix-only until W5) and `issuer` (Linux-only by design).
- The test/ceremony harnesses `attended-run`, `interop-host`, and `relay-it`; a default compile check would not exercise their example or integration targets.

## Manual coverage and follow-ups

- Run Android builds, emulator checks, and physical-device scenarios (including cellular and genuine hardware attestation) separately. CI does not substitute for the attended pairing/registration runs, a real Gentle Shell TUI session, or W8 on Windows hardware.
- No dedicated `relay-it` job: [the pinned-relay suite](../crates/relay-it/README.md) requires the ignored `spikes/.upstream/orca` checkout and the prepared relay under `spikes/01-relay-identity/work/`. The vendored snapshot has the mobile/shared closure, not Orca's `cloud/` relay sources or cloud lockfile. Run the ignored relay tests manually with the pinned checkout until reproducible CI inputs can be provided. Ordinary relay harness tests still run in the Rust workspace job.
