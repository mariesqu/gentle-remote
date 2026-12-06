# Orca mobile interoperability fixture (T23)

Test-only; neither the Node package nor the Rust fixture ships. Requires Node 24
(tested on 24.22.3), Cargo, Bash, Git, tar, pnpm 12.18.0, and the pinned Orca source.
Run from the Gentle Remote repository root:

```sh
. "$HOME/.cargo/env"
GENTLE_REMOTE_ORCA_COPY=$(bash packages/interop-harness/scripts/prepare-orca.sh) || exit 1
export GENTLE_REMOTE_ORCA_COPY
export CARGO_TARGET_DIR="$GENTLE_REMOTE_ORCA_COPY/cargo-target"
cargo test -p gentle-remote-interop-host --test interop -- --ignored --nocapture
```

The setup verifies Orca HEAD and archives commit `8e2fc876` into system temp.
The script uses `GENTLE_REMOTE_ORCA_DIR` if set. Otherwise it looks for the
read-only Orca checkout at `spikes/.upstream/orca` in the script's Git worktree,
then at the same path in the main worktree. It determines the main worktree
from `core.worktree` in the common Git directory when configured, or from the
parent of that directory in the standard `.git` layout. If the selected path
is missing or does not have the pinned HEAD, the script exits with an error.
For a separate Git directory without `core.worktree`, set
`GENTLE_REMOTE_ORCA_DIR` to the pinned checkout's path.
pnpm installs from Orca's independent `mobile/pnpm-lock.yaml` with a frozen
lockfile and lifecycle scripts disabled. Reuse the printed scratch path for
subsequent runs; remove that scratch directory when finished. A normal
`cargo test --workspace` ignores this test and does not require Orca or Node.

## What this proves

The Node runner imports Orca's mobile offer parser and mobile encryption
primitives, and calls Orca's shared paired E2EE handshake directly. The stock
direct wrapper only supplies token auth; the shared handshake supports an
explicit Ed25519 signer. The fixture uses a loopback WebSocket with
`transport: 'direct'`, not the relay. Its device ID carries the test phone's
Ed25519 public key so the host can bind proof to a new registry entry.

The loader resolves extensionless TypeScript imports and resolves shared
sources' bare imports against the mobile lockfile. TypeScript transformation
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

## Owner decision (2026-12-05)

**Question:** "T23 (end-to-end test) can't run the reused Orca phone code as-is yet, for two reasons. (1) Its JavaScript dependencies (tweetnacl, @noble/hashes, expo-crypto) aren't installed in the pinned Orca copy. (2) expo-crypto, used only for random numbers, normally comes from the phone app runtime. The worker changed nothing and did not install anything. How should I proceed?"

**Choice:** "Install from Orca's lockfile + random-number adapter (Recommended)": "Install Orca's pinned dependencies exactly from its own lockfile into a throwaway copy (never touching the pinned checkout), and give the test a tiny adapter that answers expo-crypto's random-number call with Node's built-in secure random. The reused transport, encryption and pairing logic stay unmodified; the adapter is test-only and documented as the one platform difference."
