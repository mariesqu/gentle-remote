# Real TUI compatibility test (T6, EPIC-1 M1)

Goal: prove that the `gentle-remote-bridge` extension and the Rust `shell-client` work inside a **real Gentle Shell TUI session**, not only against the faux-model harness. It covers the M1 exit items "epoch changes on `/new`, switch and reload" and "two sessions in one agentDir do not interfere" (S1, S5 of `odd/tasks/host-foundation.md`).

You run it by hand, about 15 minutes. Nothing here changes your Gentle Shell installation or settings: the extension is loaded for one session only with `-e`, and the socket lives under your agent directory.

## Before you start
- Use a **throwaway project directory** and a model you are happy to spend a few prompts on. The example binary prints the session's own text (messages, tool arguments) to your terminal, so do not paste its output anywhere you would not paste the session.
- Node 24 or newer is what Gentle Shell already runs on. You need a Rust toolchain for the follower (`. "$HOME/.cargo/env"`).
- The bridge puts its sockets in `<agent dir>/remote`. Gentle Shell sets the agent directory for its own process (`GENTLE_PI_AGENT_HOME`), but a plain terminal does not have that variable, so set it yourself. With the default isolated home it is `~/.gentle-shell/agent`; with `gentle-shell --link` it is `~/.pi/agent`; with `--home <path>` it is that path. Below it is written `$AGENT`.
- **Run this block in every terminal you open (B, A and C)**: exported variables exist only in the terminal where you typed them, and an empty `$BRIDGE` makes `gentle-shell -e` try to load the current directory as an extension.

```sh
cd /path/to/gentle-remote                      # your checkout
export AGENT="$HOME/.gentle-shell/agent"       # adjust for --link or --home, see above
export REPO="$(git rev-parse --show-toplevel)"
export BRIDGE="$REPO/packages/gentle-remote-bridge/src/extension.ts"
echo "AGENT=$AGENT BRIDGE=$BRIDGE"            # both must be non-empty absolute paths
mkdir -p /tmp/grc-compat-a /tmp/grc-compat-b
```

If `$AGENT/remote` ends up too long for a unix socket (over 100 bytes) the bridge uses a per-user directory under `$TMPDIR` instead (see `README.md`); then follow that directory in step 1 and mention it in your report.

## 1. Build the follower and start it (terminal B)
```sh
cd "$REPO"
. "$HOME/.cargo/env"
cargo build -p gentle-remote-shell-client --example follow
mkdir -p "$AGENT/remote"; chmod 700 "$AGENT/remote"   # only if it does not exist yet
cargo run -q -p gentle-remote-shell-client --example follow -- "$AGENT/remote"
```
It prints `watching <dir> for s-*.sock` and then waits. If it prints `does not exist`, `$AGENT` is wrong or empty in this terminal: go back to the setup block. It follows every `s-*.sock` that appears, prints one line per event, and follows a path again when it reappears (a reload). Leave it running. Stop it with Ctrl-C when you are done.

Output lines look like this (the tag in brackets is the socket file name, one per session):
```
[s-1a2b3c4d5e6f] hello epoch=<16 hex> session=<uuid> rev=1 oldest_rev=1 working=false question_open=false
[s-1a2b3c4d5e6f] event rev=2 kind=agent {"state":"start"}
[s-1a2b3c4d5e6f] closed by the bridge (clean end of stream)
```

## 2. Start a real session with the bridge (terminal A)
```sh
cd /tmp/grc-compat-a
gentle-shell -e "$BRIDGE"
```
`-e` loads the extension from this repository for this process only. Expected:
- No error banner mentioning `gentle-remote-bridge`. If you see "could not start", copy the whole message into your report and stop here.
- Terminal B prints a `hello` line for a new `s-….sock` and an `event … kind=session {"phase":"start","reason":"startup"}`.
- In another shell: `ls -ld "$AGENT/remote"` shows `drwx------` and `ls -l "$AGENT/remote"` shows the socket as `srw-------` owned by you.

## 3. In the session, in this order
Write down what terminal B printed after each action. "Expected" is what must be true; extra event lines are fine.

1. **A prompt.** Type `say hi in five words`.
   Expected: `kind=agent {"state":"start"}`, `kind=message` with `"phase":"start"` and `"phase":"end"` for the user message and again for the assistant message (the assistant `text` is the reply), then `kind=agent {"state":"settled"}`. Revisions (`rev=`) increase by exactly 1 with no gaps and no `RESYNC` line.
2. **A tool call.** Type `run the bash command: echo hello-from-compat-test`.
   Expected: `kind=tool_execution` with `"phase":"start"`, `"toolName":"bash"` and the command in `args`, then `"phase":"end"` with `"isError":false`.
3. **A permission prompt.** Ask for an action that makes Gentle Shell show a confirmation or permission dialog under your current permission settings, for example `run the bash command: touch /tmp/grc-compat-test-file`. If nothing asks, say which action you tried.
   Under the default `Permissions: NORMAL` a `touch` in `/tmp` may run without any dialog (the 2026-12-04 run saw none; see `t6-result.md`); then note the action and move on.
   Expected: `kind=ui_prompt` with `"phase":"start"` and a `title`, while the dialog is still open. While it is open, stop the follower in terminal B (Ctrl-C) and start it again with the same command: its new `hello` line must show `question_open=true` (and `working=true` if the agent is mid-turn). Answer the dialog; the restarted follower prints `kind=ui_prompt {"phase":"end"}`. A restarted follower never errors: it just prints a fresh `hello`.
4. **A redaction check.** Type `remember this fake secret: password=hunter2hunter2 and token ghp_abcdefghijklmnopqrstuvwxyz0123456789` (both are fake).
   Expected: in the `kind=message` lines the text shows `[REDACTED]` in place of both values; neither value appears anywhere in terminal B. (Redaction is best effort, see `src/redact.ts`; this only checks that the common shapes are masked in a real session.)
5. **`/new`.** Run `/new`.
   Expected in terminal B: for the old tag a `kind=session {"phase":"shutdown","reason":"new"}` (or, if Gentle Shell tears the session down differently, a clean `closed by the bridge`), then **a different tag** (the new session id hashes to a new socket) with a `hello` whose `epoch` and `session` both differ from before, `rev` small again, and a `session` start event. The old socket file is gone: `ls "$AGENT/remote"`.
6. **Reload.** Run `/reload`.
   Expected: the current tag prints a shutdown event and `closed by the bridge`; the **same tag** reappears within about a second with a **new epoch** and the **same session id**, `rev` starting again from a small number. No error banner.
7. **Switch session** (only if your Gentle Shell has it, for example the session picker or `/resume`): switch to another session.
   Expected: the same behaviour as `/new`: the old stream ends, a new tag or epoch appears.

## 4. A second session (terminal C)
```sh
cd /tmp/grc-compat-b
gentle-shell -e "$BRIDGE"
```
Expected: terminal B now shows a second tag. Send a prompt in terminal C, then one in terminal A.
- Events of each prompt appear only under its own tag, with independent `rev` and `epoch`.
- A permission prompt open in one session does not set `question_open` in the other session's `hello`.
- Both sessions keep working and neither bridge reports a startup error.

## 5. Shutdown and a crash
1. In terminal C run `/quit` (or Ctrl-D). Expected: its tag prints `kind=session {"phase":"shutdown","reason":"quit"}` and `closed by the bridge`; its socket file disappears; terminal A is unaffected.
2. Optional: find the `pi` process of terminal A's session and `kill -9` it. Do not pick it by `pgrep -fl gentle-shell` alone: other Gentle Shell sessions (including the one you may be working in) match too. Use `ps -o pid,ppid,command -t <tty of terminal A>` (find the tty with `tty` in terminal A before starting the session), and kill the `pi` (node) process, not the `gentle-shell` launcher: killing the launcher only hangs up the terminal and the session shuts down cleanly. Expected: its tag ends with an `error:` or `closed` line, and a stale `s-….sock` file may remain. Start `gentle-shell -e "$BRIDGE"` again in the same directory and resume the same session if you can: it must start without a bridge error (a stale socket nobody listens on is replaced; a live one is never removed).
3. Quit the remaining sessions and stop the follower with Ctrl-C. Check `ls -l "$AGENT/remote"`: no socket of a quit session remains, and no `*.lock` file is left behind.

## 6. Checklist to paste back
Copy this block, fill it in, and paste it. Do not paste session text; the `rev=`/`kind=` fields and your yes/no answers are enough.

```
environment: macOS <version>, gentle-shell <version from `gentle-shell --version`>, node <version>, agent dir <path used>
bridge loaded with -e without a banner error: yes/no   (message if no: ...)
socket dir drwx------ and socket srw------- owned by me: yes/no
1 prompt: agent start, message start/end x2, agent settled seen: yes/no; revs contiguous, no RESYNC: yes/no
2 tool call: tool_execution start (bash, args) and end (isError false): yes/no
3 permission prompt: ui_prompt start seen: yes/no (which action: ...); restarted follower hello showed question_open=true: yes/no; ui_prompt end seen: yes/no
4 redaction: [REDACTED] shown, fake values absent: yes/no
5 /new: old stream ended with shutdown or clean close: yes/no; new tag with different epoch and session: yes/no; old socket removed: yes/no
6 reload: same tag came back: yes/no; new epoch: yes/no; same session id: yes/no
7 switch session: n/a or same result as /new: ...
second session: separate tag: yes/no; events isolated: yes/no; question_open isolated: yes/no; no errors: yes/no
quit: shutdown event + socket removed: yes/no; other session unaffected: yes/no
kill -9 then restart: no bridge error: yes/no/skipped
anything unexpected (error lines, RESYNC, gaps in rev, banners, hangs): ...
```

A failure in any line is a finding, not a reason to retry silently: report it with the follower's output around it (with message text removed).
