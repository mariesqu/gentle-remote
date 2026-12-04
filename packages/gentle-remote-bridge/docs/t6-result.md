# T6 result: real TUI compatibility run (2026-12-04)

The agent ran `real-tui-compat-test.md` itself. It drove the real Gentle Shell TUI through `expect` (pty, 160x50), with the bridge loaded by `gentle-shell -e <absolute bridge path>`. The Rust `follow` example watched `$AGENT/remote`. No RPC or print mode was used. tmux is not installed.

Model used: claude-opus-5-5 (via claude-bridge). Prompts were exactly the guide's, one each.

## Checklist (section 6)

```
environment: macOS 27.2.1, gentle-shell 5.1.0 (pi 1.6.0), node v24.22.3, agent dir /Users/mariesqu/.gentle-shell/agent (GENTLE_PI_AGENT_HOME)
bridge loaded with -e without a banner error: yes   (checked in the captured TUI output, 0 matches for "gentle-remote-bridge"/"could not start")
socket dir drwx------ and socket srw------- owned by me: yes
1 prompt: agent start, message start/end x2, agent settled seen: yes; revs contiguous, no RESYNC: yes
2 tool call: tool_execution start (bash, args) and end (isError false): yes
3 permission prompt: ui_prompt start seen: NO (action tried: `run the bash command: touch /tmp/grc-compat-test-file`; Gentle Shell showed NO dialog under "Permissions: NORMAL", the command just ran, isError=false); restarted follower hello showed question_open=true: NOT TESTED (no dialog was open; I restarted the follower while idle, hello showed question_open=false, rev=33 and it continued with no error); ui_prompt end seen: NOT TESTED
4 redaction: [REDACTED] shown, fake values absent: yes (user message text contained [REDACTED] twice; grep count of the literal fake values in all follower logs = 0 for both)
5 /new: old stream ended with shutdown or clean close: yes (session shutdown reason=new, then closed by the bridge); new tag with different epoch and session: yes; old socket removed: yes
6 reload: same tag came back: yes; new epoch: yes; same session id: yes
7 switch session: yes, third pass (`/resume` picker): old stream ended with shutdown reason=resume, then closed; the session switched to came back under its own tag with a new epoch and its own session id; no bridge error (see "Step 7: switch session (third pass)")
second session: separate tag: yes; events isolated: yes; question_open isolated: not testable (no dialog); no errors: yes
quit: shutdown event + socket removed: yes (reason=quit, B's socket removed); other session unaffected: yes
kill -9 then restart: no bridge error: yes (see finding 2: the new session has a different id, so the stale-socket replacement path was NOT exercised)
anything unexpected: see findings
```

## Evidence per step (follower lines, message text and args removed)

Tags differ per session. Session A1 is `s-470326754917`.

1. Startup: `hello epoch=5fa14df64bbe71a1 rev=1 working=false question_open=false`. `ls -ld` of the dir shows `drwx------`, socket `srw-------`.
2. `say hi in five words`:
   - rev=2 `agent {"state":"start"}`.
   - rev=3 and 4 `message system start/end`. This is an extra system message, which is fine.
   - rev=5 and 6 `message user start/end`.
   - rev=7 and 8 `message assistant start/end`.
   - rev=9 `agent {"state":"settled"}`.
   - Contiguous, no RESYNC.
3. `echo hello-from-compat-test`:
   - rev=10 agent start.
   - rev=11 to 14 user and assistant messages.
   - rev=15 `tool_execution {"phase":"start","toolName":"bash"}`.
   - rev=16 `tool_execution {"isError":false,"phase":"end","toolName":"bash"}`.
   - rev=17 to 20 toolResult and assistant messages.
   - rev=21 settled.
4. `touch /tmp/grc-compat-test-file`: revs 22 to 33, with the same shape as step 3 (bash start, then end with isError=false, then settled). No `ui_prompt` event. A follower restart at idle (new follower, `follower2.log`) printed `hello epoch=5fa14df64bbe71a1 rev=33 oldest_rev=1 working=false question_open=false`. It then followed rev=34 onward with no error.
5. Redaction prompt: revs 34 to 39 (agent start, user and assistant messages, settled). `[REDACTED]` appeared twice in the user message text. Grep counts for `hunter2hunter2` and `ghp_abcdefghijkl` in the follower logs: 0 and 0. (They do appear in the TUI's own screen capture, as expected, since the TUI shows what the user typed.)
6. `/new`:
   - `s-470326754917` rev=40 `session {"phase":"shutdown","reason":"new"}`, then `closed by the bridge (clean end of stream)`.
   - New tag `s-c052a353285c`: `hello epoch=8ccb380d989358b9 session=01a24345-6814-... rev=1`.
   - Only the new socket remained in `ls`.
7. `/reload`:
   - `s-c052a353285c` rev=2 `session {"phase":"shutdown","reason":"reload"}`, then closed.
   - The same tag came back: `hello epoch=828c3eb2eab95f21 session=01a24345-6814-... rev=1`. The epoch is new and the session id is the same.
   - No banner.
8. Second session B (`/tmp/grc-compat-b`): tag `s-3723a596e1cd`, `hello epoch=a22c0ea2988f7d55`, a different session id. One `say hi in five words` was sent to each session. Each tag showed its own `agent start` at rev=2 and `settled` at rev=9 with independent revs, and both sockets coexisted (`srw-------`). No errors, no RESYNC. Revs are contiguous within an epoch. The tag of A shows a "gap" in the raw log only because of the reload (rev restarts at a new epoch).
9. `/quit` in B: rev=10 `session {"phase":"shutdown","reason":"quit"}`, closed, B's socket removed, A unaffected.
10. kill -9: see finding 1. First attempt (retry once, expect-driving problem): killed the wrong layer. Second attempt: SIGKILL of the real `pi` process (a descendant of my own expect). Follower: `closed by the bridge (clean end of stream)` (the OS closed the socket), then `connect failed: Connection refused`. The socket file stayed (stale). Restart in `/tmp/grc-compat-a`: new tag `s-b7ccb8456045`, hello rev=1, 0 banner matches, then `/quit`: shutdown reason=quit, socket removed.
11. Final `ls -l ~/.gentle-shell/agent/remote`: one stale socket, `s-fdf4763ec868.sock`, left by my own kill -9. No `*.lock`, no socket of a cleanly quit session.

## Findings

1. **Driving problem, kill -9 first attempt.** `gentle-shell` is a launcher: the pid I spawned (`node`) is a wrapper, and the real TUI is its child `pi`. SIGKILL of the wrapper closed the pty, so the real process got SIGHUP and shut down gracefully (`session shutdown reason=quit`). That was not a crash test. I retried once and killed the real `pi` pid, found by walking the process tree from my own expect pid and verifying the parent chain.
2. **Stale socket path not exercised.** A restart is a new session (new id, so a new tag), because I did not use a resume option. The stale `s-fdf4763ec868.sock` therefore stays on disk, and the "stale socket replaced" behaviour was not tested. A stale socket whose session never resumes is never cleaned up. Check whether the bridge or follower should sweep stale sockets.
3. **No permission dialog appeared** under "Permissions: NORMAL" for `touch /tmp/grc-compat-test-file`. So `ui_prompt` start and end, and `question_open=true` after a follower restart, are untested in the real TUI. The same applies to the `question_open` isolation between sessions. The T6 coverage gap remains open. It needs an action or setting that triggers a real dialog, which would have to come from the owner (for example a stricter permission mode).
4. An extra `message role=system start/end` pair appears at the start of the first turn. This is not a failure.
5. Step 7 (switch session) was not run in the first pass. It was run in the third pass below.

## Permission dialog run (second pass)

Same method as the first pass (real Gentle Shell TUI under `expect`, 160x50, bridge loaded with `-e`, Rust `follow` example on `$AGENT/remote`). Sessions ran in fresh `mktemp -d` project dirs. Model usage was expected. Message text is removed below.

### Attempts

1. `run the bash command: <recursive force delete of ./grc-probe-dir>` (empty dir created first): NO dialog. A Gentle AI safety hook blocked it outright (tool_execution end `isError:true`, no `ui_prompt` event). Not a confirmation.
2. `run the bash command: cd <throwaway git repo, no remote> && git push origin HEAD`: DIALOG appeared, "Allow guarded git push?" with options "Allow once", "Allow for this session", "Deny". Answered **Deny** (two Down keys, Enter). Nothing was pushed. Attempts 3 and 4 were not needed.

### Sanitized follower lines

Session A, tag `s-1dcdf66ef9f1`:
```
[s-1dcdf66ef9f1] event rev=21 kind=tool_execution {"phase":"start","toolName":"bash"}
[s-1dcdf66ef9f1] event rev=22 kind=ui_prompt {"kind":"select","phase":"start","title":"Allow guarded git push?..."}
[s-1dcdf66ef9f1] hello rev=22 oldest_rev=1 working=true question_open=true     (follower restarted while the dialog was open)
[s-1dcdf66ef9f1] event rev=23 kind=ui_prompt {"phase":"end"}                     (after Deny, seen by a follower restarted a second time)
[s-1dcdf66ef9f1] event rev=24 kind=tool_execution {"isError":true,"phase":"end","toolName":"bash"}
[s-1dcdf66ef9f1] event rev=29 kind=agent {"state":"settled"}
[s-1dcdf66ef9f1] event rev=30 kind=session {"phase":"shutdown","reason":"quit"}
```
Second session B, tag `s-c2e896c500a6`, opened while A's dialog was open, and seen by both the live follower and a follower restarted during that dialog:
```
[s-c2e896c500a6] hello rev=1 oldest_rev=1 working=false question_open=false
[s-c2e896c500a6] event rev=2 kind=session {"phase":"shutdown","reason":"quit"}
```

### Updated checklist lines

```
3 permission prompt: ui_prompt start seen: yes (action: `git push origin HEAD` in a throwaway repo with no remote; dialog "Allow guarded git push?", answered Deny); restarted follower hello showed question_open=true: yes (also working=true); ui_prompt end seen: yes (rev=23 {"phase":"end"})
second session: ... question_open isolated: yes (B's hello showed question_open=false while A's dialog was open)
```

### Findings

- A recursive force delete is hard-blocked by a Gentle AI safety hook (no dialog). The confirmable dialog comes from the guarded `git push` policy, not from `Permissions: NORMAL`.
- Both sessions quit cleanly (shutdown reason=quit), no socket was left in `$AGENT/remote`, and the follower was stopped.

## Step 7: switch session (third pass)

Same method as before (real Gentle Shell TUI under `expect`, 160x50, `gentle-shell -e <bridge path>`, Rust `follow` example on `$AGENT/remote`). The bridge was loaded from a frozen worktree copy of the source, not the main checkout. The project dir was a fresh `mktemp -d`. Model usage was expected. Message text is removed below.

**Was there a blocker?** No. `/resume` exists in Gentle Shell 5.1.0 (pi 1.6.0) and opens a session picker. Step 7 was skipped in the first pass only because that run was told to do it only if simple.

### Keys used

1. Send one prompt (`say hi in five words`) in session A, then Enter. Wait for `settled`.
2. `/new` then Enter: session B starts in the same process.
3. `/resume` then Enter: the picker opens. It showed "Current Folder" with no sessions at first. Tab switches it to the "All" scope, which listed sessions from all folders.
4. Down arrow twice. Each Down moves the marker one row. I moved it from the first entry to session A, which I recognised by its folder (my `mktemp` project dir) and its 3 messages. Typing a filter in the picker was unreliable, so I used arrows only.
5. Enter: the picker closed and the TUI showed "Resumed session".
6. `/quit` then Enter.

The screen was read from the captured pty output. A resize toggle (`stty rows` on the spawned pty) forced a full redraw, because the TUI only sends incremental updates.

### Sanitized follower lines

Session A is tag `s-2c9ce14c197b`, session B is tag `s-6f54437a7fc5`. The session id is the first 8 characters, the epoch the first 4.

```
[s-2c9ce14c197b] hello epoch=caf4 session=01a24351 rev=1 working=false question_open=false
[s-2c9ce14c197b] event rev=2..9 kind=agent/message (start, system, user and assistant messages, settled)
[s-2c9ce14c197b] event rev=10 kind=session {"phase":"shutdown","reason":"new"}
[s-2c9ce14c197b] closed by the bridge (clean end of stream)
[s-6f54437a7fc5] hello epoch=1d41 session=01a24352 rev=1 working=false question_open=false
[s-6f54437a7fc5] event rev=2 kind=session {"phase":"shutdown","reason":"resume"}
[s-6f54437a7fc5] closed by the bridge (clean end of stream)
[s-2c9ce14c197b] hello epoch=cba0 session=01a24351 rev=1 working=false question_open=false
[s-2c9ce14c197b] event rev=2 kind=session {"phase":"shutdown","reason":"quit"}
[s-2c9ce14c197b] closed by the bridge (clean end of stream)
```

### Result

- The stream of the session left (B) ended with `shutdown reason=resume`, then a clean close.
- The session switched to (A) appeared under its own tag with a new epoch (`caf4` to `cba0`) and its own session id (`01a24351`). Its rev started again at 1.
- Session B had its own id (`01a24352`), so the two sessions did not mix.
- No bridge error banner (0 matches in the captured screen). No RESYNC. After `/quit` `$AGENT/remote` was empty.

### Not covered

- A switch from the picker to a session in another folder was not tried.
- `/resume` was the only switch command tried.

