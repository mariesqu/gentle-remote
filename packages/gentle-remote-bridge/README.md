# gentle-remote-bridge (EPIC-1 M1, read-only)

Gentle Shell / Pi extension. On `session_start` it opens one private unix socket per session and streams ordered, read-only session events as newline-delimited JSON. It closes on `session_shutdown` and reopens on the next `session_start` with a new epoch. M1 accepts no command that changes a session; M2 (signed commands, approvals) is gated by the [M2 gate](../../spikes/README.md#m2-gate-canonical-definition).

## Socket
- Path: `<agentDir>/remote/s-<12 hex of sha256(sessionId)>.sock`. When that would exceed 100 bytes (macOS `sun_path` is 104) the deterministic fallback `/tmp/gentle-remote-<uid>/<10 hex of sha256(agentDir)>/s-….sock` is used, so the host can recompute it.
- Directory 0700, socket 0600, both owned by the user and never symlinks. A socket file is replaced only when it is ours and nobody listens on it; a live socket, a regular file or a symlink is refused (a bind or startup failure is reported through `ctx.ui.notify` and `console.error`, and the session keeps running without the bridge).

## Frames
Server to client: `hello {epoch, rev, oldest_rev, sessionId, working, question_open}` (unsolicited on connect, and again for a `hello` command), `event {epoch, rev, kind, data}` (kinds `message`, `tool_execution`, `agent`, `ui_prompt`, `session`), `replay {id, epoch, gap, frames}`, `gap {epoch, rev}` (live frames were dropped for a client that stopped reading), `error {id?, code, message}`.
Client to server: `{cmd:"hello", id}` and `{cmd:"replay", id, after, epoch?}`. Any other command is answered with `read_only` or `unknown_command`.

Bounds: replay ring by bytes (default 2 MiB, max 4 MiB so a replay answer stays under the 8 MiB line cap); per-connection queued bytes (default 1 MiB, then live frames are dropped and a `gap` marker follows once the client drains); 16 clients; commands up to 64 KiB. Golden frames: `crates/protocol/fixtures/frames.json`, shared with the Rust crates.

## Tests
- `pnpm test` (unit, no dependencies): `node --experimental-strip-types --test`.
- `pnpm run link-upstream` then `pnpm run test:e2e`: real pi session with a faux model and the real Gentle AI extension from the pinned `spikes/.upstream/gentle-shell` (read-only), as in spike 4.
- `crates/shell-client/tests/node_bridge.rs` drives `test/launcher.ts` from Rust.
