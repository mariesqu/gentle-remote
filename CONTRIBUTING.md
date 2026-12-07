# Contributing
Read AGENTS.md and ADRs. Work on focused branches linked to an epic. Include evidence from pinned upstream, tests, security implications and migration impact. No production implementation before EPIC-0B exit. Feasibility spike code lives only under `spikes/`, never ships and is deleted or rewritten at 0B exit. Do not add temporary production components. Gentle Shell changes live only on a local branch, and nothing is pushed to any upstream repository without owner approval. Changes to architecture require an ADR. Keep docs and diagrams current.

## CI and local checks

The [CI workflow](.github/workflows/ci.yml) runs on pull requests and pushes to `main`: Linux Rust fmt, clippy and workspace tests; Rust/Orca mobile interop; vendored Orca integrity; Gentle Mobile tests and typecheck; bridge package tests; a required RustSec and pnpm production dependency audit; and a Windows compile check for the supported subset. Use the repository Rust toolchain and Node 24 with pnpm 12.23.0 locally. For the exact job commands and Windows package list, see the workflow and [Testing](docs/TESTING_STRATEGY.md).

Android builds, emulator and physical-device tests, the pinned real-relay integration suite, and attended runs (including W8 on Windows hardware) are separate from CI. Do not treat a green CI run as evidence that those checks passed.