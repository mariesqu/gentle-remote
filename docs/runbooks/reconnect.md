# Phone reconnect: attended A22 run (T14c)

This is the owner-run table that proves a real relay reconnect while the phone is locked (EPIC-4 L20, T14). The phone reconnects through the relay, re-proves its connection key with no unlock, re-checks the registry pin and resyncs the session it followed. It is a debug build: the screen is the T14c debug screen, not the final UI (T12/T13).

Owner decision (2026-12-09): **a long lock, with a permanent notification.** While the app holds a connection, an Android foreground service shows an ongoing notification so the phone keeps the relay connection through a lock of any length. This run checks that with a lock of 15 minutes or more.

Use your own values for every `<…>` placeholder. Never paste a pairing code, token, key or passphrase into notes or evidence; the lines to keep are listed in [Evidence](#evidence).

## Before you start

- A phone paired **before T14** stores no dial data or reconnect credential and cannot reconnect: pair it again (step 2). If an old entry of the same phone is still in the registry, remove it with [`revoke`](revoke.md).
- You need on the Mac: the pinned `gentle-remote` host binary, the files named in [`pair`](pair.md) and [`serve`](serve.md), a fresh relay token kept fresh as `serve.md` describes, and one Gentle Shell session you can start in a terminal.
- On the phone: USB debugging on, a secure lock (PIN or pattern) set, the SIM with mobile data, and Wi-Fi available to switch off.
- **Never run `pair` and `serve` together.** They share one relay host control connection, so the second one kicks the first (`relay control connection closed`). Pair (step 2), let `pair` exit, then start `serve` (step 3).
- **`serve` needs the agent directory:** pass `--agent-dir ~/.gentle-shell/agent` or set `GENTLE_PI_AGENT_HOME=~/.gentle-shell/agent` (see [`serve`](serve.md)).
- **Sessions need the bridge loaded.** Start the session as `GENTLE_PI_AGENT_HOME=~/.gentle-shell/agent gentle-shell -e <repo>/packages/gentle-remote-bridge/src/extension.ts`; a session without it is not listed.
- **Start Metro without `CI=1`.** `CI=1` disables file watching and served a 19-hour-old bundle. After switching branches start it with `pnpm start --localhost --clear`.
- **Open the app once with the screen on** before locking. An app started while the screen is off cannot start the foreground service (Android 12+).
- Lock the phone with `adb -s <serial> shell input keyevent 26` and check it with `adb -s <serial> shell dumpsys window | grep isKeyguardShowing` (it must say `true`).
- The phone stays plugged into the Mac by USB for logcat. A phone on USB power does not enter Doze by itself, so **step 8 forces it**.

## Run table

Every wait is 90 s at most unless the step says otherwise. If a step does not pass within its wait, **stop there**, note the step number and what the log said, and do not retry blindly or accept an unexpected trust prompt.

| # | You do | You will see | A pass looks like |
|---|---|---|---|
| 1. Prepare the phone | In `apps/gentle-mobile`: `pnpm start --localhost` (leave it running). In another terminal: `adb -s <serial> install -r <path-to>/app-debug.apk`, then `adb -s <serial> reverse tcp:8081 tcp:8081`, then `adb -s <serial> logcat -c` and `adb -s <serial> logcat -v time -s ReactNativeJS` (leave it running; `-v time` stamps each line, which step 7b needs). Open the app and the Metro project from the dev launcher. | The app title and the debug blocks. A notification permission prompt appears when the first Mac connects (step 4). | The app opens and logcat prints `GentleKeystore self-check` lines without `FAIL`. |
| 2. Pair again | On the Mac, run `gentle-remote pair` as in [`pair`](pair.md). On the phone tap **Scan QR**, scan, check the device label, tap **Connect**. At the Mac terminal compare the approval-key fingerprint and the TEE or StrongBox level, type `yes`, then the signing passphrase. | The phone shows its pairing progress. The Mac prints `Committed registry head:` and `Activation sent.` | The phone reports a paired state. The Mac did **not** print `activated; reconnect credential not installed`. If it did, stop and pair again. |
| 3. Serve and a session | On the Mac, start a Gentle Shell session in a terminal and leave it running (the phone lists sessions each time it connects, so start it **before** step 4). Run `gentle-remote serve` as in [`serve.md`](serve.md) and keep it open. | `Serving paired phones for relay host <relay-host-id> at registry head <counter> <digest-prefix>`, then `Session list: <directory>`. | The head is the one `pair` printed last, and the session list directory is where your session runs. |
| 4. Connect, notification and pin | Reopen the app on the phone. Allow the notification permission when asked. If the Mac row asks you to confirm the trust list, the phone does not show its digest: type the **first 8 hex characters** of the digest the Mac printed (the 12-character prefix in the `serve` startup line `registry head <counter> <digest-prefix>`, or in the `pair` output) into the box and tap **Confirm trust list**. If the phone says `Does not match the Mac; do not confirm.`, stop: do not confirm, and check the Mac's registry with [`pair`](pair.md) step 4. | The Mac row goes `connecting`, then `connected, N sessions`. The phone shows an ongoing notification titled `Gentle Mobile`, text `Connected to your Mac` (`Reconnecting to your Mac` while it is still connecting). | Mac: `Phone connected: <fingerprint-prefix>` and `Phone reconnect credential renewed`. Logcat: `reconnect: authenticated locked=false`. The notification is present and cannot be swiped away. |
| 5. Check the service | On the Mac: `adb -s <serial> shell dumpsys activity services dev.gentleremote.mobile`. | An entry for `ConnectionService`. | It shows `isForeground=true` and `foregroundServiceType=0x40000000` (special use; the field may be printed as `types=0x40000000`). |
| 6. Follow a session | On the phone tap the session from step 3 in the Mac row. | The session appears in the list; tapping it marks it `▶`. The log shows `push session.resync rev=<n>` and then events. | The log shows the resync and then at least one more `push …` line when the session does something. |
| 7. Lock, then change network | With the app **in the foreground**, press the power button to lock the phone. While it is locked run `adb -s <serial> shell svc wifi disable`, wait 60 s, then `adb -s <serial> shell svc wifi enable`, still locked. A phone without mobile data has no network at all while Wi-Fi is off. A Samsung may not rejoin Wi-Fi while dozing until a scan: run `adb -s <serial> shell cmd wifi start-scan`. Leave the phone locked and untouched. The notification must stay on the lock screen. | The phone's socket closes or its probe times out, and the app redials in the background. No screen to watch: read logcat. | Within about 90 s: logcat shows `reconnect: connection lost (…)` or `reconnect: dial failed (…)`, then `reconnect: authenticated locked=true`, then `push session.resync` for the followed session. Mac: `Phone disconnected: <prefix>` then `Phone connected: <prefix>` (and a renewal line). |
| 7b. Timers fire while locked | With the phone still locked, on the Mac stop `serve` (Ctrl-C), wait 60 s, then start it again with the same command. | No screen to watch: read logcat. While `serve` is down the phone's dials fail and its backoff timers run on JS timers. | While the phone is **still locked**, logcat shows `reconnect: dial attempt=<n>` lines with `<n>` growing and the gaps between their timestamps near 1, 2, 4, 8, 16 and then 30 s (each within about ±20 %, and later if the phone slept; a gap of minutes means the CPU slept, see the note below). After `serve` returns: `reconnect: authenticated locked=true` within the next backoff gap. If the lines appear only when you wake the screen, the keep-alive headless task is not keeping the JS timers running: stop and report. |
| 8. Long lock and Doze | Keep the phone locked for **15 minutes or more** (30 is better). Once, near the start, force Doze: `adb -s <serial> shell dumpsys deviceidle force-idle`, wait 2 minutes, then `adb -s <serial> shell dumpsys deviceidle unforce`. Optionally switch cellular off for a minute and on again. | While idle is forced the connection may pause; after `unforce` it must recover without touching the phone. | The Mac still shows the phone connected (or reconnects: `Phone disconnected` then `Phone connected`) and logcat shows another `reconnect: authenticated locked=true` within 90 s of `unforce` or of mobile data returning. The notification stays throughout. If the connection never returns, stop and see the battery note. |
| 9. Unlock | Unlock the phone and open the app. | The Mac row says `connected`. The followed session shows `▶`. | The log shows a fresh reset and `push session.resync rev=<n>` for the followed session (state from before the lock is not reused). The Mac row is `connected`. |
| 10. Revoke (negative) | On the Mac, run `gentle-remote revoke` for this phone as in [`revoke.md`](revoke.md): `--list`, then the revoke with its fingerprint prefix, `yes` and the passphrase. Wait 5 s. | `serve` notices the change on its next check (every 2 s). The phone's row ends in `stopped: revoked` with a **Try again** button. The notification goes away once no Mac is live. | Mac: `Phone disconnected: <prefix>`, and the phone's next attempt `Phone refused: device not authorized`. **Do not tap Try again** unless you want to see a second refusal. |
| 11. Close the app | (Optional) Pair again and reconnect, then swipe the app away in the recents screen. | The ongoing notification disappears. | `dumpsys activity services dev.gentleremote.mobile` no longer lists `ConnectionService` as foreground. |

## Evidence

Keep these lines, copied from the two terminals (no pairing code, token or key values):

- Logcat, in order: `reconnect: authenticated locked=false` (step 4), `reconnect: connection lost (…)` or `reconnect: dial failed (…)` (step 7), `reconnect: authenticated locked=true` (steps 7 and 8), `push session.resync rev=<n>` after each reconnect. A `reconnect: detail appState=<state> attempt=<n>` line follows each authenticated line. For step 7b keep the timestamped `reconnect: dial attempt=<n>` lines taken while the phone was locked.
- `serve`, with the Mac time of each: `Serving paired phones …`, `Phone connected: <prefix>`, `Phone disconnected: <prefix>`, `Phone reconnect credential renewed`, and in step 10 `Phone refused: device not authorized`. See the table of lines in [`serve.md`](serve.md).
- The `dumpsys activity services` lines for step 5.
- The phone model, Android version, whether it was on cellular, and how long the lock lasted.

A pass for the lock claim needs `locked=true` on the authenticated line **and** the matching `Phone connected` on the Mac, after step 7's network change and again after the long lock.

## If the connection does not come back

- **Timers late while locked (step 7b).** The connection service holds no wake lock: Doze ignores wake locks, and a permanent partial wake lock drains the battery. While subscribed, the host's 60 s keepalive frame wakes the CPU, so a dial can be up to about a minute later than its backoff delay. If gaps are much longer (several minutes) the CPU slept with no traffic: report it, and a bounded partial wake lock will be added to the service.

- **Samsung battery settings.** On a Samsung (One UI), open Settings, then Apps, then Gentle Mobile, then Battery, and choose **Unrestricted**. Also turn off "Put unused apps to sleep" for the app (and "Auto optimize daily" if it is on), and check Device care or Battery does not list Gentle Mobile under sleeping or deep-sleeping apps. Then repeat from step 7.
- **No notification permission.** If you denied the prompt in step 4, the service still runs but the notice shows only in the Task Manager (the "active apps" list), not in the shade. Allow it in the app's notification settings and repeat.
- **`reconnect: dial failed (host_offline 4404)`.** The relay answered that the Mac's host is not connected (seen while `serve` restarts); 4408, 4409, 4429 and 4503 are other relay refusals. The phone backs off and retries, and never asks to pair again. Check that `serve` is running.
- **`reconnect: dial failed (relay_refused 4401)` four times, then `stopped: repair_needed`.** Only relay code 4401 (bad credential) counts. The relay no longer accepts the phone's reconnect credential (it lapses 30 days after its last renewal, or `serve` was not renewing it). Pair the phone again.
- **`stopped: trust_list_changed (<code>)`.** The Mac's registry head does not extend the phone's pin. That is a refusal, not a retry: pair the phone again unless you changed the registry on purpose.
- **Nothing in logcat while locked.** Check `adb devices` still lists the phone. Logcat over USB keeps running while it is locked.

## What this run does not cover

- It is a debug build with the debug screen. The designed UI is T12/T13.
- A process the system kills (low memory, "force stop", reboot) is not restarted: the service is not sticky and there is no JS to reconnect. Reopen the app.
- Push wake-up while the app is closed is T37.
