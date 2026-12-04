# Spike 4 — bridge extension, local channel, remote-approval hook

Spec: odd/tasks/epic-0b-spikes.md **S4** and **S8 (spike 4)**. Pins: Gentle Shell d351ebc (installed 5.1.0 / pi 1.6.0), Node v24.22.3. Throwaway code only.
Nothing was committed or pushed. Local gentle-shell branch `spike/remote-approval-hook`; its `origin` push URL is disabled.

## Verdicts

| Question | Verdict |
|---|---|
| S4 channel: unix socket in agentDir, 0600, streams events from a (faux-model) session, takes prompt/steer/abort | **GO** |
| S4 remote approval resolves a Normal-mode permission prompt | **GO, with a Gentle Shell change** (small hook, proven end to end). Without the change: NO-GO, terminal-only fallback. The change is on a local branch only; needs owner sign-off before any upstream PR |
| S4 required decision: approval-key registry protection | **Keychain-protected integrity key (restricted to the signed `gentle-remote` binary) as the mechanism, plus terminal confirmation of each new key.** Keychain half is verified only on the ACL level from Node; the signed-binary half needs the Rust binary (see section 4) |
| S8: `sendUserMessage` / `ctx.abort` from a socket callback across /new, switch, reload | **Works while the extension instance is live; throws after replacement. The bridge must close on `session_shutdown` and reopen on `session_start`** (proven) |
| S8: where Normal-mode confirmations are raised, can a hook be added | **Located and hooked** (section 2) |
| S8: should the bridge disable the feed inbox | **Cannot from an extension; recommend not relying on it** (section 4c) |

## 1. What was built

- `bridge-extension.ts` — Pi extension. On `session_start` it creates `<agentDir>/remote/` (0700, owner checked, not a symlink) and listens on `bridge.sock` (umask 0177 around bind, then chmod 0600). NDJSON protocol: `hello`, `event{epoch,rev,kind,data}`, `result`. Event kinds: `message`, `tool_execution`, `agent`, `ui_prompt` (including `permission_request` / `permission_closed`). Commands: `hello`, `replay{after}`, `prompt`, `steer`, `abort`, `permission.resolve`. Guards ported from `extensions/gentle-desktop-feed.ts` (held prompt during manual compaction / tree, `refusesPrompts`) and `lib/desktop-feed-actions.ts:332-349` (no `!`, here also no `/`, question open, 4000 chars). `epoch` is random per bridge instance, `rev` increments per event; a command carrying a stale `epoch` is refused. `verifyCommand` is the seam for the signed-command check (EPIC-5); not implemented.
- `client.ts` — Node stand-in for the Rust client.
- `e2e.test.ts` — real pi `AgentSessionRuntime` + faux provider (`fauxProvider`, no network, no paid call) + the real `extensions/gentle-ai.ts` + the bridge, a stand-in TUI context whose dialogs stay open until answered or aborted. Real `git push` runs only against a scratch bare repo under `scratch/`.
- `gentle-shell-hook.patch` — full diff of the gentle-shell branch against d351ebc (tracked diff plus the two new files). `patch -p1 --dry-run` against a pristine d351ebc export applies cleanly. Stat: `extensions/gentle-ai.ts | 38 (+25 -13)`, new `lib/permission-external-resolution.ts` (~115 lines), new `tests/permission-external-resolution.test.ts` (7 tests).
- Scratch agent home: `spikes/04-bridge/scratch/h-*/a` (GENTLE_PI_AGENT_HOME / PI_CODING_AGENT_DIR, per-test, removed at test end). The real `~/.pi` / `~/.gentle-shell` were never touched. `node_modules` in the spike dir is a symlink to the gentle-shell checkout's, which is itself a directory of symlinks into the installed 5.1.0 package store (the checkout had no `node_modules`); both are git-ignored.

## 2. The approval hook (S8: where confirmations are raised)

Normal-mode tool-permission confirmations are raised in `extensions/gentle-ai.ts` (pinned lines before my edit):
- `requestToolConfirmation` (def ~L3105): the single choke point. It emits `pi-permission-system:permission-request` (`waiting`/`approved`/`denied`) around the dialog and wraps it in the herdr lifecycle.
- `confirmCommand` (~L3117–3250): guarded bash commands, uses `ctx.ui.select` (Allow once / session / always / Deny) or `ctx.ui.confirm`; called at ~L3212.
- Path-outside-worktree consent (~L13490): `ctx.ui.confirm`, with a post-approval staleness re-check.
- Other `ctx.ui.confirm` call sites (profile apply, review recover/reclaim, etc.: L6195, 6653, 6720, 6966, 7079, 8198, 8593, 11463) are not tool permissions and are untouched. Auto mode has its own classifier path (`lib/auto-permission-*.ts`), also untouched.

Minimal hook (branch diff, `gentle-shell-hook.patch`):
- `lib/permission-external-resolution.ts`: `onPermissionPending(listener)` (process-wide registry on `Symbol.for(...)` so separately loaded extension modules share it) and `awaitPermissionDecision`. Each pending prompt hands listeners a `PermissionResolution {requestId, toolName, title, message, digest(sha256), resolve("allow"|"deny")}`.
- First wins, atomically: the terminal path calls `attempt.claim()` right after the human answers and before any side effect (session grant, always-allow write); `resolve()` returns false once anything decided. An external win aborts the terminal dialog through the `AbortSignal` that pi's `showExtensionSelector` honours (`interactive-mode.js:2302-2313`), so the TUI dialog closes.
- External decisions are only allow-once or deny; never a session/always grant. External allow re-runs the path site's staleness check (`stillSame`) and is downgraded to denial if it fails.
- With no listener registered the dialog arguments are byte-identical to before (no options argument is added), so existing tests' recorded argument arrays still match. Event payloads are unchanged.
- Verification of the remote decision (device signature, nonce, expiry) is the extension's job: the bridge issues the nonce inside its `permission_request` event, and `permission.resolve` is refused unless `requestId`, `nonce`, `digest` match (S8 adoption: nonce from the extension, not the host daemon).

## 3. Evidence

Reproduce (from the repo root; Node v24, no network):

```
cd spikes/.upstream/gentle-shell
node --experimental-strip-types --test tests/permission-external-resolution.test.ts
node --experimental-strip-types --test tests/permission-allowlist.test.ts tests/path-consent-fence.test.ts tests/child-safety.test.ts
cd ../../04-bridge
node --experimental-strip-types --test e2e.test.ts
```

Observed:
- New unit tests: 7 pass. RED: the same file against a pristine d351ebc export fails with `ERR_MODULE_NOT_FOUND` for `lib/permission-external-resolution.ts` (the e2e RED was not run separately).
- `e2e.test.ts`: 5/5 pass, three consecutive runs, ~1.4 s each:
  1. socket 0600, dir 0700, owner uid, path length < 104; `hello` carries `epoch`; events contiguous in `rev`; `replay{after}`; stale epoch refused; prompt via socket reaches the faux model and its answer streams back as `message` events.
  2. `!ls`, `  !ls`, `/new`, `/gentle:status` refused as `terminal_command`; empty → `invalid`; 4001 chars → `too_long`; none reached the model. During a **real** manual `session.compact()` (faux summarizer held open) one prompt is held (`queued`, `after: compaction`), a second is refused `session_compacting`, and the held prompt is delivered after compaction. While a `ui_prompt` is open prompts are refused `question_open`.
  3. `abort` from the socket interrupts a running `sleep 30` tool turn; session goes idle.
  4. Real Gentle AI Normal-mode prompt for a guarded push (to a scratch bare remote): `permission_request` event with nonce+digest; terminal dialog is open concurrently; remote prompt refused `question_open`; wrong nonce → `mismatch`; correct allow → push executed, terminal dialog `aborted`, `permission_closed state=approved`; a second resolve → `no_pending`. Remote deny → ref absent. Terminal "Allow once" answered first → ref present, late remote deny refused. 
  5. Lifecycle (below).
- Existing tests, 83 files matching `permission|gentle-ai|desktop|path-consent|child-safety|yolo|auto-` (1527 tests): branch 21 failures, pristine d351ebc 25 failures; every failing test name on the branch also fails on the pristine export (the failures are environment- or flake-related, e.g. "session TMPDIR and exact files from both session skill indexes…", also failing on base). No new failure. `path-consent-fence`, `permission-allowlist`, `child-safety` fail only that one baseline test. The full `pnpm test` (incl. provider-contract and runtime-harness stages) was not run.

### Lifecycle answer (S8 spike-4 question 1)

From `e2e.test.ts` test 5 and `docs/extensions.md` ("Captured old `pi` / old command `ctx` session-bound objects are stale after replacement and will throw if used"; `session_shutdown` reasons `quit|reload|new|resume|fork`):
- A socket callback may call `pi.sendUserMessage` / `ctx.abort()` / `ctx.isIdle()` as long as the extension instance that created them is live (same as the feed's `fs.watch` callback). Proven in tests 1–3.
- After `/new` (`runtime.newSession()`), session switch (`switchSession`) and `session.reload()` the old instance's `pi.sendUserMessage` and `ctx.abort` **throw** (asserted for all three), and pi emits `session_shutdown` then constructs a fresh instance and `session_start`. The bridge therefore closes server + clients + socket on `session_shutdown`, and re-listens with a new `epoch` on `session_start`; the old client sees EOF (asserted), reconnects, gets a new `epoch` (all epochs distinct) and a new `sessionId` where the session changed. Commands carrying the old `epoch` are refused (`stale_epoch`). Exactly one bridge is live at a time (open/close counts asserted).
- Not covered by the harness: the actual TUI `/new`, `/resume` code paths and `ui_prompt_start/end` as emitted by the real TUI (the harness emits them by hand); the owner steps below cover them.

## 4. Answers and decisions

### a) Local channel: unix socket vs files — **socket**
- The files path (`desktop/{inbox,outbox}/*.json`, `desktop-feed-actions.ts`) is polling/`fs.watch`-based, 16 KiB cap, 60 s staleness, 256-id replay window, no ordering or backpressure, and has no peer identity beyond file ownership. A socket gives ordered streaming with revision/epoch, per-connection backpressure, immediate close on session replacement and a single place for signature verification.
- Socket cost: Linux/macOS `sun_path` limit (104 on macOS; the scratch path was ~80). agentDir overrides with long paths need a fallback (short symlink or a hash-named socket under the agent dir); to decide in EPIC-1.
- **Same-uid verification:** Node has no `getpeereid` / `SO_PEERCRED` / `LOCAL_PEERCRED`. The spike's gate is filesystem-only (dir 0700 owned by the user, not a symlink, socket 0600). Per-connection peer credential checks need the Rust side (`UnixStream::peer_cred`, or `getpeereid`) for the host, and the extension side cannot check its peer from Node at all, so the **signature check in the extension is the real authentication**, not the socket permissions.

### b) Hook feasibility: shown (sections 2–3). Requires a Gentle Shell change; keep it on the local branch until the owner approves an upstream PR (ADR-0015 path). Fallback if rejected: v1 approvals terminal-only (degraded scope, owner sign-off).

### c) Feed inbox
`extensions/gentle-desktop-feed.ts:194` only runs the whole feed when `PI_PROGRAM_STATUS_APP === "gentle-shell"`; there is no separate switch for the inbox. An extension cannot turn it off. Options: (1) accept it as a documented same-user residual risk (it already is: any same-user process can write files the session trusts); (2) propose an upstream opt-out for the action inbox (not implemented here); (3) launch without that env (also loses the Herdr/desktop snapshot). **Recommendation: (1) now, (2) as a follow-up request**, and never treat the bridge socket as stronger than the inbox unless the bridge verifies device signatures itself (that is what makes the socket meaningfully stronger).

### d) REQUIRED decision — approval-key registry protection
Threat: a same-user process edits the registry to add its own approval public key, then signs "approvals" and commands. Note that this is a registry **integrity** problem (public keys), not secrecy.

Evidence, macOS `security(1)` on a scratch keychain (`keys/scratch.keychain-db`, not in the search list; login keychain untouched):
- Item added with defaults: `security dump-keychain -a` shows `applications (1): 0: /usr/bin/security`, and `security find-generic-password -s spike-default -w <keychain>` printed the secret, rc=0, no prompt. **A default CLI-created item is readable by any same-user process through the `security` tool.** Storing the MAC key this way gives no protection.
- `-T ""` → trusted list empty (`applications (0)`): access by any binary needs a user UI prompt. `-T <path>` → only that binary listed (`security` removed): item created with `-T $(command -v node)` listed `/opt/homebrew/opt/node@24/bin/node`. So ACL restriction to a named binary is expressible from the CLI at creation time. The read-by-trusted-binary and prompt-by-others behaviour was not exercised (a read by an untrusted tool shows a GUI prompt; not tested to avoid prompts on the owner's screen).
- Trust for the listed binary is bound to its code signature: `node` here is ad-hoc signed (`codesign -dv`: `Signature=adhoc`), which pins the exact cdhash, so every rebuild of an ad-hoc binary would lose access; a stable designated requirement needs a Developer ID (or at least a persistent signing identity). A file-based keychain item ACL needs no entitlement or provisioning profile; the data-protection keychain / access groups would need entitlements and are impractical for a plain CLI binary. Node itself cannot read keychain items except by shelling to `security`, which is exactly the tool that must not be trusted, so the real mechanism **needs the Rust binary** (Security.framework `SecAccessCreate` + `SecTrustedApplicationCreateFromPath`, or `SecKeychainItem` APIs).

Comparison:
- *Terminal confirmation of each new approval key* — works today, any OS, and is what stops a **remote** attacker or a compromised relay from adding a key. It does **not** stop a same-user process from editing the registry file directly (nothing signs the file), so alone it is insufficient against the stated threat.
- *Keychain item restricted to the signed binary* — used as the **integrity key (HMAC/signing key) for the registry file**: any edit by another process invalidates the MAC, and other processes cannot read the key without a macOS prompt. Same-user code injection into the signed binary and a user clicking "Always Allow" remain out of scope. macOS-only; needs signing identity and the Rust binary.

**Decision (recommended, to be recorded before EPIC-1 M2):** registry integrity = HMAC over the registry using a login-keychain item whose ACL trusts only the signed `gentle-remote` binary; additions = terminal confirmation of the key fingerprint (displayed in the terminal/session UI, not in the phone-facing channel). Both are required: Keychain protects the file, terminal confirmation protects the add path. **If** the Rust spike cannot get a binary-only ACL working with a stable signing identity, fall back to remote approvals and signed commands being terminal-only (the S4 degraded scope, owner sign-off required).

## 5. Follow-ups for the Rust part (T6 and EPIC-1)
- Implement `peer_cred` uid check on accept; reject on mismatch. Decide the socket-path-length fallback.
- Rust client for the NDJSON protocol: handle `hello`/`epoch` resync, `replay{after}` gap flag, reconnect after `session_shutdown`.
- Rust: create the Keychain MAC item with `SecAccess` trusting only the signed binary; verify with a second, untrusted binary that access is prompted/denied; test with an ad-hoc vs a Developer ID signature and across rebuilds.
- Replace `verifyCommand` with the signed-command check (S8 fields: host key fingerprint, session ID, epoch, device ID, expiry, idempotency key, per-device counter held by the extension, request digest).
- Permission hook: decide whether to propose it upstream; extend to Auto-mode prompts and to the `ask_user` tools (out of scope here); expose the hook through a documented event instead of the global registry if upstream prefers.
- Bridge: persist the per-device counter; bound ring size by bytes; the `permission` slot supports one prompt at a time (confirmations are serial in the current code; verify for parallel tool calls).
- Payload sizes: the bridge truncates message text to 2000 chars and tool args to 500; real snapshot/history sizing belongs to spike 1 (S6).

## 6. Could not verify / limits
- No real TUI session: pi's TUI-emitted `ui_prompt_start/end`, real `/new`, `/resume` keybindings and the Shell's yolo/Auto modes were not driven. The faux harness uses the real `AgentSessionRuntime`, real Gentle AI extension and real bash tool.
- Keychain: the trusted-binary read path, the denial/prompt for an untrusted binary and Developer-ID behaviour were not exercised.
- Full `pnpm test`, typecheck and `check:runtime-modules` were not run; if upstreamed, `build:runtime-modules --check` and `typecheck` must be run (`lib/permission-external-resolution.ts` is not a generated module).
- Failures on the pristine base (25 vs 21) vary between runs, so the comparison is "no branch-only failure", not a stable count.
- The checkout's `node_modules` symlink directory is untracked in the gentle-shell checkout and is not part of the patch.

### Manual steps for the owner (real session; this uses a paid model, so it was NOT run)
1. `cd spikes/.upstream/gentle-shell && git branch --show-current` must print `spike/remote-approval-hook`.
2. `mkdir -p /tmp/gr-agent` then start the branch's extensions against a scratch home with a throwaway repo as cwd, for example:
   `GENTLE_PI_AGENT_HOME=/tmp/gr-agent PI_CODING_AGENT_DIR=/tmp/gr-agent GENTLE_PI_CONFIG_HOME=/tmp/gr-agent/cfg pi --no-extensions -e <repo>/spikes/.upstream/gentle-shell/extensions/gentle-ai.ts -e <repo>/spikes/04-bridge/bridge-extension.ts` (adjust flags to the installed pi; the installed 5.1.0 `gentle-shell` binary does not contain the hook).
3. In another terminal, `nc -U /tmp/gr-agent/remote/bridge.sock` shows the `hello` and events. Send `{"id":"1","cmd":"prompt","text":"hello"}` and confirm the TUI runs it.
4. Ask the model to run a guarded command in a throwaway repo; when the TUI dialog is up, send `permission.resolve` with the `requestId/nonce/digest` from the `permission_request` event: the dialog must close and the command run. Repeat answering in the terminal first and confirm a late remote answer is refused.
5. Run `/new`, `/resume`, `/reload` in the TUI: the `nc` connection must close and a reconnect shows a new `epoch`.

## Files
- `spikes/04-bridge/{bridge-extension.ts, client.ts, e2e.test.ts, gentle-shell-hook.patch, RESULT.md, .gitignore}` (`node_modules` symlink, `scratch/`, `keys/` git-ignored).
- gentle-shell branch `spike/remote-approval-hook` (uncommitted working tree): `extensions/gentle-ai.ts`, `lib/permission-external-resolution.ts`, `tests/permission-external-resolution.test.ts`.
- Scratch outside the worktree: `/tmp/gs-base-*` (pristine d351ebc export used for the baseline comparison), `/tmp/gs-base-path`, `/tmp/gs-new-*`, `/tmp/gs-base-*` result files; keychain file `spikes/04-bridge/keys/scratch.keychain-db` (git-ignored, contains only the dummy value `s3`).
