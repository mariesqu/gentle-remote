# ADR-0022: Selective reuse of Gentle Shell Desktop remote work

Status: Accepted 2026-12-07

## Context

Gentle Shell Desktop added a session server (list, attach, snapshot, events, pending questions and restore), Tailscale-only phone access, a PWA and ntfy push. See `gentle-shell-gpui` at `99602367`: [`docs/remote.md`](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/99602367/docs/remote.md) and [`docs/security.md`](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/99602367/docs/security.md).

**Owner's north star:**

> "remember that our north start was to provide native mobile experience without any tunnel dependency, so users can selfhost the relay and own the connections".

## Decision

> "How should Gentle Remote use Alan's new remote work, keeping our north star (native app, no tunnels, self-hosted relay, you own the connections)?": "Keep our path, reuse his pieces (Recommended)".

- Keep the native mobile app, outbound-only connections to the self-hosted Orca relay, and E2EE v2. Keep `gentle-remote-bridge` for CLI-started sessions.
- Add the Desktop local session server later as a second, read-only source for Desktop-started sessions (T36). An adapter in our Rust host uses the local socket only for list, attach, snapshot and events. It translates them into our revision/epoch DTOs under the existing device authorization and workspace allowlist. Desktop keeps session ownership; no write RPCs, hub, web, SSH, Tailscale or pairing listeners are reused.
- Use the PWA as a native-UI reference (T35): the Needs you / Error / Working / Open inbox, transcript and composer, pending-question UI, and reconnect states. Use [`crates/server/web/tests/app.test.mjs`](https://github.com/Gentleman-Programming/gentle-shell-gpui/blob/99602367/crates/server/web/tests/app.test.mjs) as event-folding reference cases, not as a runtime or transport dependency. Composer and answer flows inform later signed interactions; they do not add controls to the read-only slice. Move the `gentle-shell-gpui` design-reference pin from `6809785` to `99602367` for UI reference only; this is not a runtime dependency pin.
- After the walking skeleton, consider optional push (T37): a generic wake signal via an optional self-hosted ntfy-style service. Fetch details over E2EE; the payload carries no title, machine name, session ID, question ID, deep link or action. Push is never mandatory.

## Rejected parts

| Part | Why we do not reuse it |
| --- | --- |
| Required tailnet | Adds a tunnel dependency where the user should be able to operate their own relay and connections. |
| Plaintext hub | The hub handles session plaintext; our relay is for routing and must not see session contents. |
| Tailscale-owner authentication | Tailnet identity is not proof of an enrolled, attested phone and does not replace our device and workspace checks. |
| File-backed pairing keys with broad RPC | Copyable keys and broad command access do not meet our hardware-backed device and least-privilege requirements. |
| Metadata-leaking push payload | Titles, machine names and session links reveal information outside E2EE even without transcript content. |

## Consequences

- The walking skeleton remains CLI-backed, native and read-only. No new network listener or transport is needed, and official estimates do not change.
- The Desktop adapter must preserve snapshot/subscription continuity and resync on gaps using the existing DTO contract. It adds a local integration to maintain, not another session owner or remote trust boundary.
- Optional push keeps session details out of the notification service, but the service can still observe delivery timing. Core behavior must work without it.

Credit: Gentle Shell Desktop (gentle-shell-gpui) by Alan / Gentleman Programming.
