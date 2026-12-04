# gentle-remote-bridge (EPIC-1 M1, read-only)

Gentle Shell / Pi extension. On `session_start` it opens one private unix socket per session and streams ordered, read-only session events as newline-delimited JSON. It closes on `session_shutdown` and reopens on the next `session_start` with a new epoch. M1 accepts no command that changes a session; M2 (signed commands, approvals) is gated by the [M2 gate](../../spikes/README.md#m2-gate-canonical-definition).

## Socket
- Path: `<agentDir>/remote/s-<12 hex of sha256(sessionId)>.sock`. When that would exceed 100 bytes (macOS `sun_path` is 104) the deterministic fallback `<per-user temp>/gentle-remote/<10 hex of sha256(agentDir)>/s-….sock` is used, so a host running as the same user with the same environment can recompute it. The per-user temp directory is `$TMPDIR` (per user on macOS), else `$XDG_RUNTIME_DIR`; it must be absolute, owned by the user and not writable by others. The shared `/tmp` is never used, because another user could pre-create our directory there. When no such directory exists the bridge fails closed with an error that names `TMPDIR`.
- Bridges starting on the same path are serialised by `<socket>.lock` (exclusive create, holds the owner's pid; a dead owner's lock is taken over). Under the lock a stale socket is unlinked only if it is still the very file that was probed, so a socket bound meanwhile is never removed.
- Directory 0700, socket 0600, both owned by the user and never symlinks. A socket file is replaced only when it is ours and nobody listens on it; a live socket, a regular file or a symlink is refused (a bind or startup failure is reported through `ctx.ui.notify` and `console.error`, and the session keeps running without the bridge).

## Frames
Server to client: `hello {epoch, rev, oldest_rev, sessionId, working, question_open}` (unsolicited on connect, and again for a `hello` command), `event {epoch, rev, kind, data}` (kinds `message`, `tool_execution`, `agent`, `ui_prompt`, `session`), `replay {id, epoch, gap, frames}`, `gap {epoch, rev}` (live frames were dropped for a client that stopped reading), `error {id?, code, message}`.
Client to server: `{cmd:"hello", id}` and `{cmd:"replay", id, after, epoch?}`. Any other command is answered with `read_only` or `unknown_command`.

Bounds: replay ring by bytes (default 2 MiB, max 4 MiB so a replay answer stays under the 8 MiB line cap); per-connection queued bytes (default 1 MiB, then live frames are dropped and a `gap` marker follows once the client drains; a single event is always sent when nothing else is queued); replay answers are bounded separately (twice the ring) so a legitimate replay never disconnects a healthy client, while a peer that keeps requesting replays without reading is still disconnected; 16 clients; commands up to 64 KiB. An event whose data cannot be serialised is sent as `{truncated:true}` and still takes its revision, so revisions stay contiguous.

## What leaves the extension
Message text, tool arguments and prompt titles pass through `src/redact.ts` before they are streamed: private key blocks, bearer/basic tokens, JWTs, common API token prefixes, AWS access key ids, credentials in URLs and `password=`/`secret=`/`token=`/`api_key=` style assignments are replaced by `[REDACTED]`, then the text is clipped (never splitting a UTF-16 surrogate pair). **This is best effort and not a security boundary**: a secret with no recognisable shape passes through. The full redaction policy (what mobile may see, per-tool rules) is decided in EPIC-5; until then everything on the stream is treated as sensitive and must stay inside the end-to-end encrypted channel. Golden frames: `crates/protocol/fixtures/frames.json`, shared with the Rust crates.

## Tests
- `pnpm test` (unit, no dependencies): `node --experimental-strip-types --test`; includes `test/extension.test.ts`, which drives the extension with a fake pi (print-mode skip, generation check, redaction, overlapping prompts, startup failure).
- Real TUI check by hand: [docs/real-tui-compat-test.md](docs/real-tui-compat-test.md), with `cargo run -p gentle-remote-shell-client --example follow`.
- `pnpm run link-upstream` then `pnpm run test:e2e`: real pi session with a faux model and the real Gentle AI extension from the pinned `spikes/.upstream/gentle-shell` (read-only), as in spike 4.
- `crates/shell-client/tests/node_bridge.rs` drives `test/launcher.ts` from Rust.
