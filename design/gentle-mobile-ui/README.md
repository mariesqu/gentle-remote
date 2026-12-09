# Gentle Mobile: production UI design (T43)

Three artboards, each holding all six screen sets (340 px wide phone states: 27 in 03-mix, 26 in 01 and 02). **`03-mix.html` is the chosen direction**; 01 and 02 are kept as the alternatives it was mixed from. Placeholder content only ("MacBook Pro", `~/projects/app`, "Android phone"); no real hostnames, names or fingerprints.

## Baseline credit

The information design (inbox by state, transcript with quiet tool lines, composer, pending questions, reconnect banners) and the Dusk palette (near-black plum, petal pink, tinted raised surfaces, mono for paths) come from **Gentle Shell Desktop's PWA by Alan / Gentleman Programming** (`crates/server/web/app.css`, `app.js`, pinned at `99602367` of `gentle-shell-gpui`). Values were re-created as tokens, not copied as files. No Orca UI, asset or layout is used.

## Directions

| File | Direction | Trade-off |
| --- | --- | --- |
| `01-dusk.html` | Alan's palette on Material 3: large top title, M3 navigation bar, grouped cards ("Needs you / Working / Idle"), pill buttons, modal bottom sheet. Dark by default. | Friendly and recognisably Gentle Shell; cards cost density. |
| `02-paper.html` | Ink-and-paper: flat ruled list with a status rail and filter chips, bubble replies, full-height approval sheet, squarer controls. Light by default. | Calmer, denser, closer to Orca/T3 minimalism; less brand identity. |

| `03-mix.html` | **Chosen.** Dusk's plum and petal-pink palette and accent, with Paper's flat ruled list, status rail and squarer controls. Theme follows the Android setting (toggle starts on System). Offline and relay-blocked screens show a last-known list with no transcript. | Brand colour with density; both themes must be kept in step. |

All three share the same flows and copy, except that `01-dusk.html` and `02-paper.html` predate the trust-list confirmation step (1d) and are left unchanged; only `03-mix.html` has it.

## Chosen direction (owner, 2026-12-08)

1. "Mix: Dusk colours, Paper density (Recommended)": Dusk's plum and petal-pink brand colours and accent, with Paper's flatter, denser ruled list, status rail and squarer controls.
2. "Follow the phone's setting (Recommended)": the theme follows Android's dark or light setting. Both themes must be complete.
3. "Last-known list, no conversation (Recommended)": when the Mac is unreachable, show the last-known session names, folders, state and time, clearly marked "last known". No transcript content is kept on the phone.
4. "After the demo (Recommended)": no Stop or steer control in this round.

Second round (the remaining questions):

5. "Show it, disabled, with \"coming soon\"": the empty session list shows a disabled "New session" button with a "coming soon" note.
6. "Short warning + what to do (Recommended)": the trust-list-changed screen (6e) reads "Your Mac's trust list changed unexpectedly. Stop using this connection and check your Mac." The phone disconnects, and a "Re-pair after checking" button is shown.
7. "Open the approval sheet directly (Recommended)": the notification tap opens the approval sheet for that session, after unlock if needed. Approval still needs the fingerprint. The notification still shows no command.
8. "Gentle Remote (Recommended)": the app name on the phone is "Gentle Remote". Update visible app-name text in 03-mix only, and leave 01 and 02 as they are.

`docs/PROTOCOL.md` ("Pin at pairing") requires a step after activation: the phone fetches the new registry head, shows its counter and digest, and pins it only after the user confirms it against the terminal line `Committed registry head: <counter> <digest-prefix>`. The earlier fingerprint comparison (1b) authenticates a different value, so `03-mix.html` has it as state 1d, between "activated" (1c) and Open sessions. "They don't match" pins nothing and goes to 6e.

How `03-mix.html` applies them: it defines light and dark token sets and picks one with `prefers-color-scheme` (Android `isSystemInDarkTheme` in the app); its toggle cycles System, Light, Dark for review only. Screens 2c, 6b and 6c show rows with name, folder, state and an "as of" time under a "Last known · not live" header, with a dashed rail and no last-activity text. 3c shows "Conversation isn't stored on this phone" instead of a dimmed transcript. No Stop or steer control appears. The empty state shows a disabled "New session" with "coming soon" (2b); 6e shows the short trust-list warning with "Re-pair after checking"; the notification tap lands on the approval sheet (5a, 5e); the app is named "Gentle Remote" here (01 and 02 keep their old names).

## Rationale

- **Calm by default.** Colour appears only for state (needs you, working, live, error), always with an icon and a word.
- **The cost of an action is visible.** Send and Approve carry a fingerprint mark; a "Signed with this phone" line sits under sent messages.
- **Honest states.** Stale rows are dimmed and dated; a resync says why history changed; terminal states (revoked, registry mismatch) have no retry button.
- **The approval sheet shows the canonical request** (tool, exact command, folder) plus "What you sign": host, session and epoch, request ID and nonce, digest, expiry. Deny is signed too. "Approves this one request only" reflects that remote responses cannot create persistent rules.
- **Android-native.** Edge-to-edge, system and predictive back, `BiometricPrompt` with `BIOMETRIC_STRONG` and a per-use key, haptics (CONFIRM and REJECT, never on routine updates), one content-free notification channel, dark and light, reduced motion, 200% text scale, 44 px targets. Brand colours instead of Material You so state colours stay stable.
- **Connection never prompts.** The locked-phone reconnect (6a) shows the three T14 re-checks and says viewing needs no fingerprint while approving and replying do.

## Screens to tasks

T39 is the signed reply (composer) and T41 the signed approval (owner-confirmed). The mapping holds for all three artboards; build from `03-mix.html`.

| Screens | Task |
| --- | --- |
| 1a to 1f Pairing (scan, fingerprint, activated, confirm trust list, unconfirmed, refused) | **T12** |
| 1d Confirm your Mac's trust list (registry head counter and digest, pinned only after "They match") | **T12** (A3b, head pinning) |
| 2a to 2c Session list, empty, Mac offline; 3a and 3b live view | **T13** (read-only: composer is shown but disabled/absent in the skeleton) |
| 3c Reconnecting, 3d Resync, 6a to 6e connection states | **T14** (6d/6e also need revocation and the registry-pin refusal) |
| 4a to 4d Reply composer and signed send | **T39** (signed `session.prompt`) |
| 5a to 5e Approval sheet, expired, already answered, notification | **T41** (signed `permission.respond`); notification pattern also **T37** |

In `03-mix.html`, 2c, 6b and 6c show the last-known list (name, folder, state, time), so T13 and T14 may hold those but never conversation content.

## Open questions for the owner

Settled: 1 (T39 is the signed reply, T41 the signed approval), 2 (the mix, following the phone's theme), 4 (disabled "New session" with "coming soon"), 5 (last-known list, no transcript), 6 (short trust-list warning with "Re-pair after checking"), 7 (notification tap opens the approval sheet) and 8 (no Stop or steer until after the demo); the app name part of 9 ("Gentle Remote", in 03-mix only). 3 was settled earlier (below).

3. List scope: settled. A paired phone lists every live session on its Mac, with no per-folder allowlist (ADR-0024, owner L29).
9. App icon: settled for the demo. The owner chose the official Gentle Shell pixel rose ("use the same icon as gentle-shell-gpui the official gentle flower"). It is Alan Buscaglia's trademark, so it is used only in the private demo build, marked "pending Alan's OK", and nothing is published with it until Alan agrees in writing (task file L31). The inline placeholder icons are still placeholders.
10. Settled: the last-known list (names, folders, state, time; no transcript) is kept between launches. Clearing it would not change notifications, which carry no content and reconnect on tap (L31).

## Notes

- No `design/system.md` exists and no repo design sources were detected, so no sync was run. The Dusk tokens above are the nearest thing to a system; tokens live in each artboard's `:root` blocks (03-mix: light by default, dark via `prefers-color-scheme` or `data-theme`).
- Light-theme contrast was chosen for 4.5:1 text; it has not been measured with a tool. `03-mix.html` was rendered headless in Chrome in dark and light and the first sections inspected; 01 and 02 were not viewed.
