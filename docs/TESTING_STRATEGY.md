# Testing

In-memory transport is permanent test infrastructure only. Failed critical tests or unresolved high-risk findings block release. A green workflow covers only the rows marked `covered-by-<job>`; `planned` means additional automated coverage is needed, and `deferred` means the check stays outside CI.

## GitHub Actions

[CI](../.github/workflows/ci.yml) runs on pull requests and pushes to `main`. It cancels superseded runs on the same ref and needs only read access to repository contents.

| Job | Runner | Checks | Estimated runner minutes |
| --- | --- | --- | ---: |
| `rust` | Ubuntu | Rust from `rust-toolchain.toml`, Cargo downloads cached by `Cargo.lock`; fmt, clippy, workspace tests (including the real Node bridge with Node 24 required) | 3–6 |
| `interop` | Ubuntu | Node 24 and pnpm 12.23.0; frozen, scripts-disabled harness install via `prepare-orca.sh`; opt-in Orca mobile/Rust interoperability test | 2–4 |
| `vendor-verify` | Ubuntu | `node scripts/vendor/orca.mjs verify` checks the vendored path set and manifest hashes without fetching Orca | 1 |
| `mobile` | Ubuntu | Node 24 and pnpm 12.23.0; frozen install, Node tests, Keystore verifier fixtures and typecheck; no Android build or emulator | 1–3 |
| `windows` | Windows | Compile-only check for the allowlist below | 2–4 |
| `bridge` | Ubuntu | Node 24 and pnpm 12.23.0; frozen install and the bridge package's default test suite | 1–2 |
| `audit` (**required**) | Ubuntu | `cargo-audit` 0.23.0 checks `Cargo.lock` against RustSec; pnpm audits the mobile production graph at the high threshold and the bridge production graph at the default threshold | 3–6 |

Budget roughly **13–26 runner minutes per run** across parallel jobs (not wall-clock time or billed minutes; Windows has a billing multiplier). These are estimates until the first hosted runs. No macOS runners are used.

Require the `audit` status check in branch protection. Investigate and fix reported vulnerabilities or record an explicit, narrowly scoped disposition in the table below. The interop harness has no separate package test script; its Node code runs through the Rust interoperability test.

The vendor job wires the integrity portion of EPIC-4 T28. It does not independently compare a self-consistent snapshot and manifest against upstream Git blobs; that requires a separate provenance check against a provisioned read-only upstream source, as described in [ADR-0021](adr/0021-orca-module-reuse.md).

### Known advisories

| Advisory | Decision | Reason | Revisit trigger |
| --- | --- | --- | --- |
| RUSTSEC-2026-0649, RUSTSEC-2026-0650 | Fixed | Updated the locked `serde_json` to 1.0.157; no ignore. | Re-evaluate if RustSec reports a regression or the lockfile changes. |
| RUSTSEC-2026-0620 | Not affected; narrowly ignored | The affected `curve25519-dalek` 4.x AVX-512 backend requires nightly compilation and runtime AVX-512. CI requires the stable channel while this exception exists. Patched 5.1.0 is already locked via `ed25519-dalek` 3; the remaining 4.1.3 comes from `x25519-dalek` 2.0.1 and `ed25519-dalek` 2.2.0. | Reassess before any toolchain channel change; remove when both dependencies move to `curve25519-dalek` 5.x. That upgrade, and deleting this exception from `.cargo/audit.toml`, is an explicit step of the EPIC-3 T26 crypto fixes. |
| GHSA-g3hv-75wg-m249, GHSA-c859-jr93-m5j4 | Tracked; moderate findings stay visible in an unfiltered, non-blocking `pnpm audit --prod` report step, and the gating step fails only at high or critical | Expo's production graph pins `minimatch` 10.2.6, and fixes are in 11.x. Mobile fails at high or critical severity; bridge retains its default threshold. | Recheck when Expo picks up a version patched for both advisories, or if either finding is raised to high or critical. |

### Windows compile check

W6 checks these packages, each prefixed with `gentle-remote-`: `e2ee`, `host-identity`, `host-signer`, `phone-pin`, `protocol`, and `registry`. The allowlist is based on `cargo metadata --format-version 1 --filter-platform x86_64-pc-windows-msvc` and a cross-check of the selected default build targets. It excludes:

- The packages whose default build dependency graph reaches `aws-lc-sys`: `attestation`, `host-trust`, `pairing`, `registration`, `registry-writer`, `relay`, and `revocation`. The Windows SDK headers needed by `aws-lc-sys` block the development Mac cross-check; this CI job deliberately does not claim coverage of those packages.
- `shell-client` (still Unix-only until W5) and `issuer` (Linux-only by design).
- The test/ceremony harnesses `attended-run`, `interop-host`, and `relay-it`; a default compile check would not exercise their example or integration targets.

## Coverage against the full strategy

| Requirement | Status | Scope |
| --- | --- | --- |
| Golden wire fixtures from pinned Orca TypeScript; cross-language encryption vectors | covered-by-rust | Fixture assertions, including the Rust/TypeScript handshake vectors. |
| Rust host against the existing Orca mobile transport; encrypted messages and legacy-handshake rejection | covered-by-interop | Reused Node transport against the Rust host, not a device run. |
| Rust host against the unmodified self-hosted Orca relay; registration with our own issuer; real relay restart and network interruption | deferred | Run the pinned-relay suite manually. |
| Pairing with local confirmation | covered-by-rust | Rust tests exercise the confirmation gate; the attended ceremony is separate. |
| Encrypted RPC on the full stack | planned | The interop job checks encrypted exchange, not the complete RPC surface. |
| Revocation closes live connections | covered-by-interop | Signed revoke closes the session and refuses reconnect. |
| Revocation invalidates resume tickets | planned | Not proven by reconnect refusal alone. |
| Digest-bound and expired permission approvals; duplicate approvals | planned | End-to-end approval coverage is not a CI gate yet. |
| Payload chunking under the relay limit | planned | An oversized-frame relay test is not a chunking test. |
| Terminal close (session ended) | covered-by-bridge | Session shutdown event and EOF. |
| Host sleep and daemon stop (host-offline state) | planned | Bridge shutdown is not host-offline coverage. |
| Malformed frames and replay | covered-by-rust | Protocol parsing and replay tests. |
| Mobile suspend/resume and incompatible versions | planned | Legacy-handshake rejection is covered separately above. |
| Slow subscribers, snapshot gaps, and bridge replay/resync recovery | covered-by-bridge | Local stream, backpressure, gap, and replay tests. |
| Simultaneous terminal/mobile commands; end-to-end reconnect recovery | planned | Local bridge recovery and relay reconnect tests do not prove the full stack. |
| Pinned Gentle Shell and real TUI compatibility: feed snapshot, inbox actions, bridge event stream, and approvals | deferred | Run in a real TUI; bridge package tests are not a replacement. |
| Physical Android over cellular | deferred | Record reproducible end-to-end runs outside CI. |
| Formatting, clippy, unit/integration tests and property-style invariant checks | covered-by-rust | Rust workspace checks. |
| Dedicated fuzz testing | planned | A randomized invariant test is not a continuous fuzz campaign. |
| Dependency audit | covered-by-audit | Required RustSec and production mobile/bridge checks. |
| Schema drift checks | planned | Golden fixtures and vendor integrity do not replace a schema drift gate. |
| Full interoperability matrix | planned | Current CI runs one Linux mobile/Rust path plus a Windows compile check. |

## Manual coverage and follow-ups

- Run Android builds, emulator checks, and physical-device scenarios (including cellular and genuine hardware attestation) separately. CI does not substitute for the attended pairing/registration runs, a real Gentle Shell TUI session, or W8 on Windows hardware.
- No dedicated `relay-it` job: [the pinned-relay suite](../crates/relay-it/README.md) requires the ignored `spikes/.upstream/orca` checkout and the prepared relay under `spikes/01-relay-identity/work/`. The vendored snapshot has the mobile/shared closure, not Orca's `cloud/` relay sources or cloud lockfile. Run the ignored relay tests manually with the pinned checkout until reproducible CI inputs can be provided. Ordinary relay harness tests still run in the Rust workspace job.
