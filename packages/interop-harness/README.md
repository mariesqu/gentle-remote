# Orca mobile interoperability fixture (T23)

Test-only; neither the Node package nor the Rust fixture ships. Requires Node 24
(tested on 24.22.3), Cargo, Bash and pnpm. Run from the Gentle Remote repository root:

```sh
. "$HOME/.cargo/env" &&
  bash packages/interop-harness/scripts/prepare-orca.sh &&
  cargo test -p gentle-remote-interop-host --test interop -- --ignored --nocapture
```

Setup installs from the harness’s own pinned lockfile with `--frozen-lockfile`
and `--ignore-scripts`. The runner reads `vendor/orca/8e2fc8760f659832fbe5e1d948526348839034f4/`
directly; no upstream checkout, copied tree, or scratch install is needed.
A normal `cargo test --workspace` ignores this test and does not require Node.

## What this proves

The Node runner imports Orca's mobile offer parser and mobile encryption
primitives, and calls Orca's shared paired E2EE handshake directly. The stock
direct wrapper only supplies token auth; the shared handshake supports an
explicit Ed25519 signer. The fixture uses a loopback WebSocket with
`transport: 'direct'`, not the relay. Its device ID carries the test phone's
Ed25519 public key so the host can bind proof to a new registry entry.

The loader resolves extensionless TypeScript imports and resolves shared
sources' bare imports against the harness lockfile. TypeScript transformation
is needed for upstream parameter properties. No Orca source is patched.
The only platform replacement is `expo-crypto.getRandomBytes` backed by
Node's built-in `randomBytes`.

The Rust integration test binds the one-use invite and proof to the channel
and exchanges encrypted text both ways. A fixture-only registration stub uses
the real single-use challenge store and P-256 parsing, but does not run the
production registrar or verify Android attestation. It records the approval
key as **unverified** and uses an automatic host-local confirmation and
`SoftwareSigner` to persist a signed Pair. Nothing bypasses attestation in
production code. Signed Revoke and gate reload run serially with connection
admission; the registered WebSocket is closed before reload returns. The test
then verifies a fresh valid device proof is refused and Orca's legacy hello
receives no ready. This does not exercise the relay, Android hardware, or
phone-pin exchange.

## Dependency policy

The owner chose “Give the test its own version list (Recommended)” on 2026-12-06.
The Node runtime imports need only the versions from the pinned Orca mobile
lockfile: `tweetnacl` 1.0.3 (box and proof), `@noble/hashes` 1.8.0 (HKDF and SHA-256),
and `zod` 4.6.7 (pairing schema). The fixture uses Node’s built-in WebSocket,
not React Native’s WebSocket, and does not load the native sodium bindings,
UI, or Orca tooling. None of these three dependencies uses any of the twelve
Orca workspace patches listed in EPIC-4 L4.
