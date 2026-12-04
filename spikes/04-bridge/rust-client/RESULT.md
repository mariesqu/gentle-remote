# Spike 4b — Rust client for the bridge channel (T6, part a)

Spec: odd/tasks/epic-0b-spikes.md **S4** (Rust client of the local channel). Throwaway code. Pins as in ../RESULT.md (Gentle Shell d351ebc / pi 1.6.0, Node v24, cargo 1.100.1).

## Question
Can a Rust client use the spike-4 bridge socket as designed: verify the socket file and the peer uid, do hello, consume the ordered event stream with revision/epoch validation, detect gaps and replay with `after=`, and send prompt/steer/abort?

## Verdict: **GO**
The Rust side works against the unmodified spike bridge; no protocol change was needed. Peer-credential checking works on macOS through `tokio::net::UnixStream::peer_cred` (getpeereid / LOCAL_PEERCRED), which closes the gap the Node side cannot (RESULT.md of spike 4, 4a).

## What was built
- `src/lib.rs`
  - `check_socket_file`: `lstat` (no symlink), must be a socket, owner uid = ours, mode exactly 0600; parent directory a plain dir, owner = ours, mode exactly 0700.
  - `check_peer`: `peer_cred().uid() == geteuid()` after connect, before any frame is read.
  - `Tracker`: revision/epoch validation. `Accept` (rev = last+1), `Duplicate` (rev <= last, ignored), `Gap{after}` (rev > last+1, not applied), `EpochChanged` (not applied; client must resync).
  - `Client`: first frame must be `hello`; then sends `hello` and requires the snapshot's epoch to match. Every command carries the current `epoch` (stale epoch is refused by the bridge). On a gap it drops later live events and sends `replay{after: last_rev}` (live events that arrive before the replay result are covered by the replay and ignored, which avoids a spurious second gap); a `gap:true` reply (ring no longer holds the range) sets `resync_required`, the only recovery being a fresh hello. `resume(old_epoch, old_rev)` is the reconnect path: new epoch => rebuild from hello, `gap:true` => rebuild, else replay.
  - `prompt`, `steer`, `abort` commands.
- `src/main.rs`: scenario driver (`basic`, `abort`, `resume`, `refuse`) printing one JSON summary line.
- `launcher.test.ts`: Node launcher, a trimmed copy of the `createHost` harness of ../e2e.test.ts (real pi `AgentSessionRuntime` + faux provider, real Gentle AI extension, the bridge, no network, no paid model; scratch under `./scratch`), which starts the session and runs the Rust binary asynchronously (the event loop keeps serving the bridge). It imports `../bridge-extension.ts` and `../client.ts` read-only.

## Commands run (from `spikes/04-bridge/rust-client`)
```
. "$HOME/.cargo/env"
cargo test                                              # 10 unit tests, evidence/cargo-test.txt
cargo build
node --experimental-strip-types --test launcher.test.ts # 4 end-to-end tests, evidence/e2e-run.txt
```

## Evidence
`cargo test`: **10 passed, 0 failed** — tracker (contiguous, duplicate/reorder, gap does not advance, epoch change does not advance); socket-file guard (accepts 0600/0700, rejects mode 666, wrong owner, directory mode 755, symlink, regular file); `peer_cred` returns our uid and a mismatching expected uid is refused; against an in-process fake bridge: a lost revision is detected and replayed in order with `replay.after=10` and `epoch` attached to commands, `gap:true` flags `resync_required` and nothing is applied, a non-hello first frame is refused.

End to end (`launcher.test.ts`, **4/4 pass**, ~1.6 s; one earlier failure, a spurious second gap, was fixed with the "ignore live events while a replay is in flight" rule):
1. Guard: a socket with mode 0666 is refused: `{"error":"socket mode 666 != 0600","refused":true}`.
2. `basic --drop-nth 3`: hello (epoch `7862a4f4aa005fde`), prompt `say hi` accepted, assistant text `acknowledged` streamed; the third live event was discarded on purpose: `gaps:1, replays:1, replayed_frames:6, contiguous:true, resync_required:false` (14 events, rev 1..14); steer accepted and turn settled; stale epoch refused (`stale_epoch`); `!ls` refused (`terminal_command`).
3. `abort`: a scripted `sleep 30` tool turn is interrupted by the Rust `abort`; `abort_ok:true`, `settled` seen, session idle.
4. Reconnect: with the old position inside the ring `resume` => `replayed:8`; after 60 more prompts (ring of 256 overflowed, hello rev 368) the same old position => `gap` (bridge `gap:true`); a bogus epoch => `new_epoch`; after `runtime.newSession()` the old epoch => `new_epoch` (fresh epoch, rev 0).

## Findings for EPIC-1
- The pre-connect file check plus `peer_cred` is cheap and works on macOS. It is defence in depth only: it cannot distinguish the host from the agent's own same-uid shell (RESULT.md of spike 4, review finding a). Device-signature verification inside the bridge remains the real authentication.
- `gap` semantics: the bridge only knows a gap on replay (`after < ring[0].rev - 1`); an empty ring reports no gap. A production protocol should also state `oldest_rev` in `hello` so a client can decide to resync without a round trip.
- Socket path length (104 bytes on macOS) is unchanged from spike 4; the guard does not solve it.
- The client does not reconnect or back off by itself; `resume()` returns the decision (`NewEpoch`/`Gap`/`Replayed`) the supervisor needs.

## Gaps and limits
- Peer-uid check proven only against same-uid peers (a different uid cannot be created in this session); the mismatch path is tested with a wrong expected uid.
- Same-process `peer_cred` in unit tests exercises the API but not a cross-process peer (the e2e run does, bridge = Node process, client = Rust process, uid equal).
- Gap injection is client-side (discarding a received frame); a server-side drop was not produced. Backpressure and large payloads (S6) are not covered.
- Real TUI `/new` and `/resume` paths are as in spike 4 (harness only). `permission.resolve` was not driven from Rust (Node e2e covers it; signature check is EPIC-5).
- Lockfile, `target/` and `scratch/` are git-ignored via `rust-client/.gitignore`. No scratch remains.
