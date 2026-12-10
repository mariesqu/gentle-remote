# Serve paired phones

`gentle-remote serve` is the host's foreground command for phones that are already paired. It connects out to the relay, lets only activated devices in, and answers `host.info` (the signed registry head), the read-only `session.list`, and `session.subscribe` / `session.unsubscribe`, the read-only live stream of one session. Every other request is refused as `unauthorized`.

A phone that is paired and activated sees **all** live Gentle Shell sessions on this Mac, with no allowlist ([ADR-0024](../adr/0024-all-sessions-for-a-paired-phone.md)); revoke a phone you no longer trust. `session.list` finds them in the session bridge's socket directory, `<agent-dir>/remote`. `serve` takes the agent directory from `--agent-dir`, else `$GENTLE_PI_AGENT_HOME`, else `$PI_CODING_AGENT_DIR`, else `$HOME/.pi/agent`, the same order the bridge uses; with none of them `serve` still starts, prints `Session list unavailable: agent directory not found; pass --agent-dir`, and answers `session.list` with an empty list flagged `unavailable`. The second startup line, `Session list: <directory>` (with `~` for your home directory), shows which directory is read; check it is where your sessions run. The list carries session IDs and states only, never transcript content. `session.subscribe` follows one of those sessions through the same bridge socket (all its checks apply) and sends the bridge's already-redacted events to that phone over the encrypted channel only; `serve` never logs them, and a session that fails a check reads as not found. A phone follows at most four sessions at once. A subscribed phone gets a small `keepalive` frame after 60 s of silence, and when the relay leg cannot take that write (the phone stopped reading and the leg backpressures) it is closed 10 s later, about 70 s in all (`Phone connection closed: write timed out`); a phone that is dead while the leg still accepts bytes is only found by the relay's or the transport's own timeouts, which can take longer; an idle phone that follows nothing is closed after 5 minutes. Each followed session may queue at most 63 event frames plus one control frame, and 2 MiB, for a slow phone; past that, only that session gets a fresh snapshot instead of a longer queue, and an event over 1 MiB is sent without its content, marked `truncated`. Revoking a phone, or its disconnecting, closes its bridge connections at once. It opens no inbound port and never asks for the registry passphrase: it only reads the registry, so there is no signer file.

Run it after [`pair`](pair.md), in a terminal you keep open. To remove a phone while it runs, use [`revoke`](revoke.md): `serve` notices the change on its next check, closes the phone's connection and revokes its relay credential.

```sh
gentle-remote serve \
  --identity-file '<host-identity-file>' \
  --registry-file '<approved-device-registry>' \
  --relay-origin 'https://relay.example.com' \
  --relay-token-file '<private-token-file>' \
  [--agent-dir '<gentle-shell-agent-dir>']
```

To see sessions, pass `--agent-dir ~/.gentle-shell/agent` (or set `GENTLE_PI_AGENT_HOME=~/.gentle-shell/agent`), and start each session with the bridge loaded: `GENTLE_PI_AGENT_HOME=~/.gentle-shell/agent gentle-shell -e <repo>/packages/gentle-remote-bridge/src/extension.ts`.

**Do not run `pair` and `serve` at the same time.** They share one relay host control connection, so the second kicks the first (`relay control connection closed`). Stop one before starting the other. While `serve` restarts, a phone logs `reconnect: dial failed (host_offline 4404)` and retries by itself.

The first line is `Serving paired phones for relay host <id> at registry head <counter> <digest-prefix>`. Check the head against what `pair` printed last. Startup stops with a non-zero exit and one static message if the origin is not a canonical HTTPS origin, the token file is not private (0600) or holds an expired token, the identity cannot be loaded, or the registry does not verify.

## Keep the token fresh

The routing token lives at most 600 s, and the relay needs a new one every few minutes. `serve` re-reads `--relay-token-file` before every use, so something must keep rewriting it with a fresh token **for the same host** (the same subject, profile, organization and `--host-id` as the first token; a token for another identity is refused). Write it atomically and keep it private. A minimal operator loop on the host, minting on the issuer over SSH every 5 minutes:

```sh
umask 077
while true; do
  tmp="$(mktemp '<private-token-dir>/token.XXXXXX')"
  if ssh '<issuer-ssh-target>' "gentle-remote-issuer --key-file '<issuer-key-file>' mint --sub '<subject>' --prof '<profile>' --host-id '<relay-host-id>'" > "$tmp"; then
    mv "$tmp" '<private-token-file>'
  else
    rm -f "$tmp"
  fi
  sleep 300
done
```

Start the loop first and let it write the file once before starting `serve`. The temporary file is created in the same directory, so the `mv` replaces the token in one step and `serve` never reads a partial file. Never print, share or commit the token. If a refresh is missed, the file holds an expired token; `serve` cannot refresh or reconnect with it, reports the token line below and retries until a fresh token is written.

## Output

| Line | Meaning |
|---|---|
| `Relay connected` | The control connection to the relay is up. Printed again after every reconnect. |
| `Output dropped <N> lines (stdout was blocked)` | The terminal stopped reading and the 256-line output queue filled; N lines were not printed. Printed when output flows again and at exit, if it can be. Serving is never held up by the terminal. |
| `Attach failed; connection dropped` / `Host full; connection refused before attach` | A phone's connection could not be attached, or was refused because the host is at its connection bound. Once per streak; a successful attach starts a new streak. |
| `relay … failed; retrying` | A connection attempt failed (once per streak of the same failure). `serve` retries with a growing, jittered delay, up to 30 s. |
| `Relay connection lost; reconnecting` | An established control connection dropped. Phones already connected stay up unless the relay closes them. |
| `Phone connected: <fingerprint prefix>` | An activated device proved its connection key. The prefix is the first four groups of its approval-key fingerprint. |
| `Phone disconnected: <prefix>` | A connected phone left, or was closed (after a revocation, a reload failure or 5 minutes idle). |
| `Phone replaced by a newer connection: <prefix>` | The same device connected again; the older connection was closed. |
| `Phone refused: <reason>` | `device not authorized` (unknown, pending and revoked devices and bad proofs look the same on purpose), `secure handshake rejected`, `proof frame malformed`, `handshake timed out` (10 s), `host busy` or `replaced by a newer connection`. |
| `Phone connection closed: write timed out` | A phone stopped reading for 10 s and was closed. |
| `Relay credential revoked for a removed phone` | A phone that is no longer in the registry lost its relay resume credential (checked at start and after every reload, via the list `<registry>.relay-devices`). |
| `Relay credential revoke failed; will retry` / `Relay device list unreadable; credentials not revoked` | The relay refused a revoke, or the list beside the registry is damaged. Printed once per streak and again hourly while it lasts; the revocation gate is not affected. `serve` retries each entry after 2 s, then 4 s, doubling up to 5 minutes. A damaged list needs restoring; until then removed phones keep a relay credential (they are still refused at the connection-key proof). |
| `Relay device list written but not durable (directory sync failed)` | The list beside the registry was updated, but the directory could not be synced; a crash right now could undo the change. |
| `Session list: session directory not found` | The directory is not there yet (no session has run with the bridge). The phone sees an empty list. Printed once, until the state changes. |
| `Session list unavailable: session directory is not private` / `… is owned by another user` | The directory is not a plain 0700 directory of yours, so nothing in it is read and the phone gets an empty list marked `unavailable`. Fix its owner or mode. Printed once, until the state changes. |
| `Session list available` | The directory became readable again after one of the lines above. |
| `Prompt not delivered: <class>` | A signed prompt from a phone could not be written to the session's Gentle Shell inbox, and the phone got `conflict`. `inbox_not_live`: the session has no live inbox (its `.owner` file is missing). `inbox_unsafe`: the inbox is not a private 0700 directory of yours, or a parent is writable by others. `inbox_io`: a write error. `inbox_task_failed`: the write task failed. `bridge_unavailable`: the session's bridge did not answer within 5 s (the phone got `conflict`). `bridge_absent`: no live bridge for the session the phone named (the phone got `invalid`). `feed_question_open` and `feed_session_compacting` (phone: `conflict`), `feed_stale` (phone: `expired`), `feed_invalid_action` and `feed_terminal_command` (phone: `invalid`), `feed_other` (any other code, phone: `conflict`): the file was written but Gentle Shell's feed refused it, and the prompt was not delivered. The refusal is final for that request: the phone signs a new one to try again. A write that takes over 5 s is answered `pending` and not printed. Printed once per class until a prompt is written. Only when signed prompts are enabled. |
| `Prompt not confirmed: feed_silent` | The prompt was written to the inbox, but the feed wrote no answer within 3 s, or the session has no outbox at all (an older Gentle Shell that writes no results: update it to see refusals). The phone got `accepted`. Check that the session is running and not busy; the prompt may still be processed. Printed once until a prompt is confirmed. Only when signed prompts are enabled. |
| `Approval not delivered: bridge_has_no_trust_config` | A signed approval from a phone reached a Gentle Shell bridge that has no trust configuration (it answered `read_only`), and the phone got `unauthorized`. Set the two variables for the Gentle Shell process and restart it: `export GENTLE_REMOTE_REGISTRY_FILE=<path of the approved-device registry>` and `export GENTLE_REMOTE_IDENTITY_FILE=<path of the host identity file>` (the bridge reads only the public key from the latter). Printed once, until a bridge answers an approval again. Only when signed approvals are enabled. |
| `Approval not delivered: bridge_too_old` | The session's bridge answered `unknown_command`: its Gentle Remote bridge extension is older than this `serve` and does not know signed approvals. The phone got `unauthorized`. Update the Gentle Remote bridge extension (and restart Gentle Shell). Printed once, until a bridge answers an approval again. |
| `Approval not delivered: bridge_absent` / `bridge_unavailable` / `bridge_error` | A signed approval could not be delivered. `bridge_absent`: no live bridge for the session the phone named (it may have ended). `bridge_unavailable`: the bridge did not answer within 5 s. `bridge_error`: the bridge failed in another way. Before the command was written the phone got `conflict`; when the bridge took the command and then did not answer (in time, or its socket closed or failed) the phone got `pending` and retries the same request, which the bridge answers idempotently. Each class is printed once until a bridge answers an approval again. Only when signed approvals are enabled. |
| `Registry reload failed; all phones refused` / `Registry reload recovered` | The registry could not be verified, so everyone is refused and every connection is closed until it verifies again. |

## Signed prompts (T39)

The `serve` core can take a phone's signed `session.prompt` and write it to the session's Gentle Shell feed inbox, `<agent-dir>/desktop/inbox/<session>/`. **`gentle-remote serve` turns this on only with `--allow-phone-input`** (see [Phone approvals and replies](#phone-approvals-and-replies)); without it `session.prompt` is `unauthorized` and `host.info` does not list it. When it is on, `serve` is the only verifier of a prompt: it checks the phone's signature against the approval key in the registry, the signed expiry (60 s, with 30 s of skew), a per-phone replay table (in memory, so a restart forgets it) and that the session is live, idle and has no open question; then it writes the file. Anything running as your user can write that inbox as well, which [ADR-0015](../adr/0015-attach-to-gentle-shell-cli.md) accepts. The prompt text, the signature and the keys are never logged. A session that is working, or has a question open, answers `conflict` and the phone retries later.

## Signed approvals (T41)

The `serve` core can take a phone's signed `permission.respond` (an allow or deny of a tool prompt, or the choice for an `ask_user` question) and hand it to the session's bridge. **`gentle-remote serve` turns this on only with `--allow-phone-input`** ([below](#phone-approvals-and-replies)); without it `serve` answers `permission.respond` with `unauthorized` and `host.info` does not list it. When it is on, `serve` only pre-filters: the schema, the phone's registered approval key, the signed expiry (120 s, with 30 s of skew) and the signature. The bridge then verifies again, against the signed registry it loads itself, and answers the request; `serve` keeps no pending requests. The bridge must have the two variables of the table above, otherwise the phone is `unauthorized`. A session that is gone, or a bridge that does not answer within 5 s before the command is written, gives the phone `conflict`; a bridge that took the command and then did not answer (in time, or its socket closed or failed) gives `pending`, and the phone retries the same request. Signatures, nonces, digests and keys are never logged. `session.steer` and `session.abort` stay `unauthorized`.

## Phone approvals and replies

Add `--allow-phone-input` to `serve` to let a paired phone send signed replies (`session.prompt`) and approvals (`permission.respond`). One flag turns on both; `host.info` then lists `session.prompt` and `permission.respond`. It needs an agent directory (`--agent-dir`, or one of the environment variables above), because the session list and the inbox live there; without one `serve` refuses to start with `--allow-phone-input needs an agent directory; pass --agent-dir`. When on, `serve` prints `Phone input allowed: approvals and replies (signed, fingerprint)` after the session line.

```sh
gentle-remote serve … --agent-dir '<gentle-shell-agent-dir>' --allow-phone-input
```

Start Gentle Shell with the bridge extension and the two variables, as **absolute paths to the same files `serve` uses** (`--registry-file` and `--identity-file`):

```sh
export GENTLE_REMOTE_REGISTRY_FILE='<your config dir>/approved-devices'
export GENTLE_REMOTE_IDENTITY_FILE='<your config dir>/host-identity'
GENTLE_PI_AGENT_HOME='<gentle-shell-agent-dir>' gentle-shell -e <repo>/packages/gentle-remote-bridge/src/extension.ts
```

The bridge verifies every approval again against that registry; without the variables the phone is `unauthorized` (`Approval not delivered: bridge_has_no_trust_config`). What each `Prompt not delivered: <class>` and `Approval not delivered: <class>` line means is in the [output table](#output). A phone connected to a `serve` started without the flag sees `unauthorized` for both methods.

## Stop

Press Ctrl-C, or send SIGTERM or SIGHUP. `serve` closes the relay control connection and exits 0.

## Troubleshooting

- **`relay control connection failed: the relay URL answered with HTTP 403 and an HTML page, which usually means a proxy or firewall blocked it` (or HTTP 407):** this is what you see whether the proxy blocks the assignment request or the control connection. A proxy category-blocks the relay domain, as described in [pair](pair.md#troubleshooting). Have `<relay-origin>` categorized or allowlisted, or run the host on an unmanaged machine. `serve` keeps retrying and recovers by itself once the block is lifted.
- **`relay token file is unusable …; retrying`:** the file is not private, holds an expired token, or holds a token for another identity. Check the refresh loop above and the file's mode.
- **`Phone refused: host busy`:** four connections are already open or in their handshake. A phone that reconnects replaces its own older connection, so this means other devices or unauthenticated peers hold slots; an unauthenticated peer frees its slot within 10 s. If it persists, check for connected phones you did not expect and revoke them.
- **A freshly paired phone cannot reconnect:** the phone reconnects through the relay with the resume credential that `pair` installed at activation. If `pair` printed `activated; reconnect credential not installed`, the phone has none: pair it again. The credential is valid for 30 days from install, and `serve` renews it each time the phone reconnects and proves its key (`Phone reconnect credential renewed`). A phone that stays away for more than 30 days is refused by the relay and must pair again. `Phone reconnect credential not renewed; it lapses 30 days after its last renewal` means the relay refused or could not take a renewal, or the control connection that announced the phone's connection ended before it authenticated; the phone's next reconnect asks again. Three more lines name why a phone's credential was skipped; each is printed once per streak, and none affects the connection. `…the relay did not name the connection's device; renewal skipped (relay too old?)`: the relay's `conn-open` carried no `relayDeviceId` (the pinned relay always does), so upgrade the relay. `…this phone has no relay device on record; re-pair it to keep reconnect working past 30 days`: the phone was paired before the reconnect credential existed (or its record was lost); pair it again. `…the relay device of the connection is not the one recorded for the phone that authenticated`: the phone authenticated with a resume token that belongs to another relay device; nothing is renewed, and that token lapses on schedule or at `revoke`. Removing a device from the registry closes its connection and `serve` refuses it; `serve` also revokes its relay credential (see the two lines below).
- **The trust list changed:** `serve` re-checks the registry every 2 s. A device removed from it is disconnected at the next check (`Phone disconnected`) and its next attempt is `Phone refused: device not authorized`. If `Registry reload failed; all phones refused` appears, the file failed verification (damaged, replaced or not a regular file): restore the registry from backup. Do not edit it by hand.
- **`Attach failed; connection dropped` or `Host full; connection refused before attach`:** each is printed once per streak. The first means a phone's connection reached the host but never sent its first frame within 5 s (a peer that stays silent, or a dropped link); it is dropped and the phone dials again. It does not delay other phones. The second means all four connection slots, or all four attaches in progress, are taken; see `Phone refused: host busy` above.
