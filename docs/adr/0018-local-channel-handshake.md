# ADR-0018: Local channel authentication and Windows transport

Status: Proposed (owner review at merge). Answers the two Windows open items of [ADR-0017](0017-platform-agnostic-host-signing-key.md) for the local channel between the host and the bridge; the owner decisions are quoted in [odd/tasks/windows-host.md](../../odd/tasks/windows-host.md) (L1–L3).

## Context

ADR-0015 built the local channel as a per-session unix socket: a 0700 directory, a 0600 socket, owner checks on both, and a peer-uid check by the Rust host (`crates/shell-client/src/guard.rs`). ADR-0017 made the host platform-agnostic: macOS, Linux and Windows. On Windows none of that carries. The Windows audit found (2026-12-05; unverified items marked):

- Only `shell-client` and `issuer` use Unix APIs in Rust (`guard.rs`: socket and directory mode and owner checks, `SO_PEERCRED`; `crates/issuer/src/store.rs`: mode and owner checks, `flock`), and the TypeScript bridge is Unix-only by design (`packages/gentle-remote-bridge/src/socket-path.ts` throws without `process.getuid`).
- Node's `net` module maps its unix-socket API to named pipes on Windows (`\\.\pipe\...`). The pipe namespace is flat, and a pipe disappears when the owning process exits, so there is no stale-socket file to sweep. `chmod`, `umask` and `stat.uid` are meaningless for pipes, and Node cannot set a DACL on its pipe (only `readableAll`/`writableAll`, which widen access, never narrow it).
- Microsoft documents that the default security descriptor of a named pipe grants read access to Everyone and anonymous (unverified on a real machine; Open items).
- Node has no `FILE_FLAG_FIRST_PIPE_INSTANCE`, so another process can squat the pipe name.
- Tokio's `NamedPipeServer` has no peer-credential API, and setting a DACL needs unsafe FFI, which this workspace forbids (`unsafe_code = "forbid"`). `reject_remote_clients` defaults to on in Tokio; Node's remote-client behaviour is unverified (Open items).
- Gentle Shell's own desktop feed treats the mode and owner checks as no-ops on Windows and relies on the user-profile ACL (`desktop-feed-store.ts:40` at the pinned d351ebc). That is the precedent for per-user files on Windows.
- A Windows `cargo check` of the crates that depend on `attestation` cannot run on this development Mac: `aws-lc-sys` (the rustls default provider through reqwest) needs Windows SDK headers (Open items).

So on Windows the OS offers neither the file-system checks nor the peer identity, and by default lets any local user read a pipe. Asked how the two sides should trust each other, the owner chose "Shared-secret handshake (Recommended)"; asked about the issuer's platform scope, the owner chose "Issuer Linux-only, no WSL (Recommended)" (both quoted with their descriptions in [windows-host.md](../../odd/tasks/windows-host.md) L3).

## Decision

### 1. The handshake

**The session token.** One canonical token per session everywhere below: `s-<h>`, `s-` followed by the first 12 lowercase hex characters of SHA-256 over the UTF-8 session id (the existing `sessionSocketName` scheme without its `.sock` suffix). The unix socket file is `s-<h>.sock`, the secret file on both systems is `s-<h>.secret`, and the Windows pipe name ends with the same `s-<h>`.

**The secret.** Each bridge start (each session stream `open`) generates a fresh 32-byte secret with the OS RNG (`randomBytes(32)` in Node, `getrandom` in Rust) and writes it to a file only the user can read **before it listens**:

- Unix: next to the socket, in the existing 0700 socket directory (the `socketDir` of `socket-path.ts`, including the long-path fallback), file mode 0600, named `s-<h>.secret`.
- Windows: `<agentDir>/remote/s-<h>.secret` (a pipe has no directory), relying on the user-profile ACL (the Gentle Shell desktop-feed precedent above; verified at W8 with `icacls`).

The host derives the secret path explicitly — on Unix, the socket's directory (the same `socketDir`, including the long-path fallback) plus `s-<h>.secret`; on Windows, `<agentDir>/remote/s-<h>.secret`, because the pipe has no directory — and reads it before it connects. The bridge removes the secret file when it stops; the next bridge start writes a new secret, so a secret file left behind by a crash holds a value no live bridge accepts.

**The exchange.** The handshake runs before any other frame on the channel; nothing else is sent until it completes. On connect the host sends the first message; the bridge no longer greets unsolicited — its unsolicited hello moves after the completed handshake. Both ends of the local channel are our own components and ship the handshake together (windows-host W2, W3); there is no version negotiation, and a peer whose first frame is anything else is closed.

Framing is the channel's existing newline-terminated JSON, UTF-8; every binary value is 32 bytes, base64url without padding (Node `Buffer.toString("base64url")`, Rust `base64` `URL_SAFE_NO_PAD`). The messages, in order:

1. host → bridge: `{"t":"auth.init","v":1,"nonce":H}` — `H` is the host's fresh 32-byte nonce.
2. bridge → host: `{"t":"auth.proof","v":1,"nonce":B,"mac":MB}` — `B` is the bridge's fresh 32-byte nonce and `MB = HMAC-SHA256(secret, T || "bridge" || H || B || C)`.
3. host → bridge: `{"t":"auth.proof","v":1,"mac":MH}` — `MH = HMAC-SHA256(secret, T || "host" || H || B || C)`.
4. On success the bridge continues with its normal greeting (the unsolicited hello). On any failure either side closes the connection; no error detail is sent to the peer.

HMAC input, byte-exact, concatenated with no separators, no trailing NUL and no newline:

- `T` is the ASCII domain tag `gentle-remote/v1/local-channel` (30 bytes).
- the role is ASCII `"host"` (4 bytes) or `"bridge"` (6 bytes).
- `H` then `B`, 32 bytes each, in that order in **both** MACs.
- `C` is the channel name, UTF-8: the socket basename on Unix (`s-<h>.sock`) or the full pipe name on Windows (`\\.\pipe\gentle-remote-<u>-s-<h>`), the exact string both sides already derive.

Every field before `C` has a fixed length per direction, so the concatenation is unambiguous. The role tag makes the two proofs distinct, so a proof cannot be reflected back at its producer.

**Rules.** HMAC-SHA256 only (Node `node:crypto`, Rust `hmac` + `sha2`; audited-primitive crates, no custom crypto). MAC comparisons are constant-time (Node `crypto.timingSafeEqual`, Rust `subtle::ConstantTimeEq`). The whole exchange — connect through the host proof — is bounded by a deadline of exactly 2,000 ms, applied independently by each side from its own connect (host) or accept (bridge); one attempt per connection, and a timeout or a failed comparison closes the connection. On Unix the existing checks still run in their existing order (socket file, connect, peer uid) and the handshake follows them.

**Test vectors.** One checked-in JSON fixture, shared by both suites (one file, read by the `gentle-remote-bridge` TypeScript tests and the `shell-client` Rust tests), the cross-language proof pattern of the e2ee golden vectors. Each vector names the secret, host nonce, bridge nonce and channel name, and the expected `MH` and `MB`; both suites must recompute every MAC from the inputs, not compare stored strings only. Negative vectors (wrong secret, role swap, nonce swap, a different channel name) must be recomputed as failures and refused.

### 2. What stays on macOS and Linux

The OS peer-uid check, the socket and directory modes and owner checks, and the stale-socket sweep stay, as an extra layer. The handshake is added on all three systems and is not optional on Unix: it is the only layer that exists everywhere, and it is the layer that carries the Windows case — the default pipe DACL lets every local user reach the channel, and only the secret keeps them out (the secret file itself is protected by the user-profile ACL on Windows — verified at W8 — and by the 0700/0600 modes on Unix). A same-user process can read the secret file on any OS; that is the same accepted residual as before (ADR-0015: anything running as the same OS user already holds the user's privileges), and the bridge still verifies device signatures for anything approval-capable ([ADR-0010](0010-authorization.md)).

### 3. Windows transport

- **Pipe name:** `\\.\pipe\gentle-remote-<u>-s-<h>`, where `<u>` is the first 12 lowercase hex characters of SHA-256 over the UTF-8 of the user-profile path and `s-<h>` is the session token defined above. The user-profile path, not the user SID: Node cannot read the SID — there is no built-in API (`os.userInfo()` returns the account name only) and reading it needs a native addon or unsafe FFI, which the no-unsafe rule forbids — while the profile path is what both runtimes already read safely (Node `process.env.USERPROFILE` / `os.homedir()`, Rust `std::env::var("USERPROFILE")`), is unique per local user on a machine, and is the base `agentDir` is resolved from. Both sides derive it from the `USERPROFILE` value; when it is unset (nonstandard), the bridge fails its start with a surfaced error and the host cannot derive the pipe name — fail closed, no guess. The name is not a secret (the pipe namespace is flat and the default DACL grants read to Everyone); authentication is the handshake.
- **Sides:** the bridge listens with Node `net` (a pipe path is a valid `net` server path; the existing `BridgeServer` shape is kept); the host connects with Tokio's `named_pipe::ClientOptions` (`tokio::net::windows::named_pipe`). No unsafe code on either side.
- **Squatting:** without `FILE_FLAG_FIRST_PIPE_INSTANCE` an impostor can pre-create the pipe, but it cannot complete the handshake (on Windows the secret file is under the user-profile ACL — verified at W8 — so another user cannot read or replace it). Squatting is thereby reduced to denial of service: the host connects to the impostor, the handshake fails, the session is simply unreachable.
- **Peer identity:** no peer-process identity is checked on Windows (no peer-credential API in Tokio; no safe DACL route). Residual risk, stated: any local user can attempt the channel and any local process can observe the pipe's existence; a same-user impostor is indistinguishable at the transport layer and remains the accepted residual above, caught only by the layers above the channel.
- **Gated until verified:** the transport ships behind a build or runtime flag that is off by default, so it is not enabled for any user until W8 has verified, on a real Windows machine, that (a) the Node pipe server rejects remote clients — if Node accepts them, W4 must reject them before the handshake runs, or this design is revisited — and (b) the secret file under `<agentDir>/remote/` is readable only by the user (checked with `icacls`). Until W8 passes, Windows remote access stays disabled by default.
- No stale sweep exists on Windows (pipes disappear with their owning process); a secret file left by a crash is replaced by the next bridge start.

### 4. Scope

The issuer stays Linux-only ("Issuer Linux-only, no WSL (Recommended)": a server component like the relay) and keeps its Unix APIs. WSL is not supported: the host itself supports native macOS, Linux and Windows, and WSL is not promised.

### 5. Unaffected

The signed prompt, steer and abort messages ([ADR-0010](0010-authorization.md)) stay the authorization layer. The handshake only authenticates the local channel: it proves both ends read the same per-session secret and grants no capability; what a connected peer may do is unchanged.

## Consequences

- The threat model changes in words (the local-channel rows: the handshake on all three systems, the Windows transport, the dropped peer-identity check on Windows). [THREAT_MODEL.md](../THREAT_MODEL.md) is not edited in this PR; the update is task W7 of [windows-host.md](../../odd/tasks/windows-host.md).
- Cost on Unix: one extra round trip (three small JSON lines) before the hello exchange, inside the 2,000 ms handshake deadline; all existing checks stay.
- Testing needs: a Windows CI runner for the pipe paths (owner decision, W6; no CI exists yet); the handshake itself is cross-tested with the shared fixture on any platform. The Windows transport stays behind its off-by-default flag until the attended W8 run passes.
- The bridge start sequence grows (generate and write the secret, then listen) and the host connect grows (read the secret, then the exchange); the greeting hello moves after the handshake, which touches every existing bridge and `shell-client` test.
- [ADR-0015](0015-attach-to-gentle-shell-cli.md) is amended by this ADR for the local channel; registry, signer, attestation, E2EE and relay are untouched.

## Open items

- **Windows build verification**, options listed, not decided: a GitHub Actions `windows-latest` job (an owner decision: no CI exists in this repository yet); `cargo xwin` locally (downloads the Microsoft Windows SDK; its licence terms need owner review); or switching the rustls provider from `aws-lc-sys` to `ring` so the `attestation`-dependent crates cross-compile on the development Mac (a crypto-provider change the external crypto review, EPIC-3 T26, must cover).
- **Verify on a real Windows machine** (currently documentation, not execution; the Decision 3 gate holds until it passes): Node's default pipe DACL; whether Node's pipe server rejects remote clients the way Tokio's `reject_remote_clients` does (if it does not, W4 must reject them before the handshake, or the design is revisited); that the secret file under `<agentDir>/remote/` is readable only by the user (`icacls`); the user-profile ACL assumption behind the desktop-feed precedent.

Changes require owner review and a superseding ADR.
