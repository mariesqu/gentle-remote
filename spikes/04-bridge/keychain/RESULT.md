# Spike 4c — approval-key registry protection (Keychain), required decision (T6, part b)

Spec: odd/tasks/epic-0b-spikes.md **S4** "Required decision (not a go/no-go)": choose the mechanism protecting the paired-device approval-key registry against same-user tampering. Throwaway code; macOS (Darwin 27.2, arm64), cargo 1.100.1.

## Question
Is "an HMAC registry key in a Keychain item restricted to the signed `gentle-remote` binary + terminal confirmation of each new approval key" feasible? What changes with a Developer ID signature vs ad-hoc? What is the fallback?

## Verdict: **FEASIBLE with a stable signing identity; NOT adequate with ad-hoc signing. Decision: adopt it, conditional on a Developer ID signed (or at least a stable certificate-signed) `gentle-remote` release binary.**
- Restricting a Keychain item to one binary works and is enforced by securityd against `security(1)` and against any other binary, including a byte-identical copy re-signed with another identifier.
- With **ad-hoc** signatures the ACL is pinned to the exact cdhash; any rebuild, even of unchanged source, loses access. Usable only for a fixed, never-rebuilt binary: unacceptable for releases/updates.
- With a **certificate-based identity** the trusted-application requirement is `identifier … and certificate leaf = H"…"`; rebuilds signed with the same identity keep access, other identifiers or ad-hoc binaries with the same identifier are denied. Developer ID provides this identity in production (see below; not tested here).
- Terminal confirmation of each new key remains required for the add path. Fallback if no stable signing identity exists, or on non-macOS: remote approvals and signed commands terminal-only (the S4 degraded scope, owner sign-off required) — or, cheaper, keep remote approvals but make the registry authoritative only in memory/terminal-confirmed per session (see Fallback).

## Method (nothing outside `spikes/04-bridge/keychain`)
`kc` is a tiny Rust binary (`src/main.rs`, raw FFI to the legacy `SecKeychain*` API; the `security-framework` 3.7 crate exposes no trusted-application ACL API) with:
- `create`: generates 32 random bytes, builds a `SecTrustedApplication` from **its own path**, `SecAccessCreate` with that single app, and adds a generic-password item with that ACL via `SecKeychainItemCreateFromContent` (calling `SecKeychainItemSetAccess` afterwards blocked indefinitely inside securityd's `changeAcl`, so the ACL must be given at creation).
- `read`: `SecKeychainSetUserInteractionAllowed(false)` then `SecKeychainFindGenericPassword`: a read that would need a prompt fails instead of showing one.
- Scratch keychain `scratch/gr-spike.keychain-db` created by `security create-keychain -p dummy <abs path>` and always passed by absolute path; unlocked with the dummy password. The user's login keychain and search list were not touched (search list printed before and after: unchanged; only the login keychain is listed). Item data is random dummy bytes; only a 4-byte fingerprint is printed.

Reproduce: `bash spikes/04-bridge/keychain/run.sh` (full transcript `evidence/run.txt`; `evidence/run1.txt` is a first, partial run that predates the ACL-at-creation fix and the cert import fix, kept for the record). Step 5 shows a system keychain prompt on the screen for up to 8 seconds.

## Evidence (evidence/run.txt)
ACL after creation by the ad-hoc signed `kc-a` (`security dump-keychain -a`, no decryption):
```
description: gentle-remote registry key (spike)  applications (1): 0: …/scratch/bin/kc-a (OK)
description: gentle-remote registry key (spike)  applications: <null>
description: gentle-remote registry key (spike)  applications (0):
```
(`security` is not in any trusted list; the `<null>` entry is the item's non-decrypt authorization and does not let anyone read the secret, as the reads below show.)

| # | Reader | Result |
|---|---|---|
| 4 | `kc-a` (the signed creator, interaction disabled) | **reads, no prompt** (`read ok len=32`) |
| 5 | `security find-generic-password -s … -a … -w <kc>` | **blocks on a user prompt** (still waiting after 8 s, killed by the script, exit 124); no secret printed. With no human it never succeeds |
| 6 | byte-identical copy at another path (same cdhash `ad00af8…`) | **reads silently** — ad-hoc trust is by cdhash/requirement, not by path |
| 7 | same binary, ad-hoc, other identifier (`com.other.tool`) | **denied**, OSStatus -25293 errSecAuthFailed (would need a prompt) |
| 8 | signature removed | process **killed by the kernel** (arm64 refuses unsigned code), cannot run at all |
| 9 | rebuild of **unchanged** source at the trusted path, ad-hoc re-signed | cdhash changed (`ad00af8…` -> `22e1688…`; the Rust build is not reproducible) -> **denied**, -25293 |
| 10 | rebuild with changed code (build-id 2), ad-hoc | cdhash `8adca3d…` -> **denied**, -25293 |
| 10b | the original build restored | reads again — access is tied to the exact code hash |

Stable identity (self-signed code-signing certificate created and kept only inside the scratch keychain; it is `CSSMERR_TP_NOT_TRUSTED` as a chain, which does not matter for the ACL; designated requirement `identifier "com.gentle-remote.spike" and certificate leaf = H"24f3662…"`):
| # | Reader | Result |
|---|---|---|
| 12 | `kc-s` creates a second item and reads it | **reads, no prompt** |
| 13 | **rebuild** (build-id 2, new cdhash `c00eb6b…`) signed with the same identity, same path | **still reads** |
| 14 | same signer, different identifier | **denied** -25293 |
| 15 | same identifier, ad-hoc signed | **denied** -25293 |

Cleanup: `security delete-keychain <abs path>` exited 0; the keychain file is gone; search list unchanged.

## Ad-hoc vs Developer ID
- Ad-hoc (`codesign -s -`): requirement is `cdhash H"…"`; every build, update or re-sign changes it (rows 9, 10), so a user would get prompts or lose the key at each update, and any process that can obtain the same bytes passes (row 6). There is no publisher identity at all.
- Developer ID (not available here; derived from the row 12-15 mechanism, **untested**): `SecTrustedApplicationCreateFromPath` records the designated requirement, which for a Developer ID app is of the form `identifier "…" and anchor apple generic and certificate leaf[subject.OU] = "<TEAMID>"` (+ the Developer ID intermediate/leaf OID checks). Updates signed by the same team keep access; an attacker cannot forge that requirement without Apple-issued team keys. Notarization is not needed for the ACL but is needed for distribution. A hardened runtime without the `get-task-allow` entitlement also blocks same-uid debugger/injection attaching to the process, which closes the main remaining hole; ad-hoc debug builds are attachable.
- The rebuild behaviour also applies to the first install: the ACL is created by the binary that first stores the key; a re-installed/updated binary must be signed with the same requirement, otherwise it falls back to the recovery path below.

## Residual risks (same-user attacker)
- Code injection or debugging of the signed process (needs hardened runtime, no `get-task-allow`, no `com.apple.security.cs.disable-library-validation`).
- The user clicking "Always Allow" on a prompt raised by another process (adds that process to the ACL); partition-list semantics were not examined (modern items can also carry `apple:`/`teamid:` partitions; items created through this legacy API showed no partition entry in the dump).
- Keychain deletion or replacement of the item by the same user: causes loss of integrity key (detected: registry cannot be verified) but not silent acceptance of forged keys; the HMAC design must fail closed.
- Reading depends on the keychain being unlocked (true in a logged-in session; a headless/ssh start can fail; handle -25308/-25293 distinctly: `kc` shows both classes surface as errSecAuthFailed when interaction is disabled).
- Legacy file-based keychain API (`SecKeychain*`, deprecated). The data-protection keychain with an access group needs entitlements/provisioning that a plain CLI does not get without an Apple Developer ID plus a provisioning profile embedded in an app bundle; it should be re-evaluated if the host ships as a bundle.

## Decision (to be recorded before EPIC-1 M2)
1. Registry integrity: HMAC-SHA256 over the registry file with a 32-byte random key stored as a generic-password item in the user's login keychain, created by the `gentle-remote` binary with an ACL naming only itself (this spike's `create`), released binary signed with a Developer ID identity and hardened runtime. Registry read fails closed when the MAC does not verify or the item is unreadable.
2. Additions: each new approval public key is confirmed in the terminal (fingerprint shown there, never through the phone-facing channel); only then is the registry rewritten and re-MACed by the signed binary.
3. Update/rebuild: signed with the same Developer ID requirement => no re-keying. A changed requirement or lost item => the registry is untrusted; re-pair devices with terminal confirmation (re-key flow in EPIC-1).

## Fallback
- No Developer ID or stable certificate (or non-macOS): the Keychain half is **not adequate**; use per-session in-memory approval keys confirmed in the terminal at each session start (registry never trusted from disk), or terminal-only approvals and signed commands (S4 degraded scope, needs owner sign-off). Linux would need a Secret Service/keyring equivalent, not examined here.
- Terminal-confirmation-only (no Keychain) protects the add path against remote attackers and a compromised relay but not against a same-user process editing the registry file; do not claim more.

## Gaps
- No Developer ID certificate was available; its behaviour is derived, not run (row 12-15 used a self-signed certificate in the scratch keychain, which exercises the same certificate-leaf requirement mechanism).
- The `security` CLI row shows a prompt would be raised, observed as a blocked process; the prompt was not interacted with and its wording/"Always Allow" outcome was not recorded.
- Login keychain was deliberately not used; behaviour there (lock timeout, "Always Allow" persistence, iCloud keychain interplay) is expected to be equivalent but unverified.
- A `SecurityAgent` process started during row 5 was still running afterwards (a launchd-managed system helper); it was left in place.
- `scratch/` still holds throwaway test files (`bin/`, a throwaway self-signed key/certificate/p12 created for row 11 and the earlier `c.pem`, `k.pem`), git-ignored, for the parent to remove; the scratch keychain itself is deleted.

---

## Self-signed identity (owner decision L7)

### How the owner runs this (interactive check, EPIC-1 M2 gate)
Run `bash spikes/04-bridge/keychain/run-interactive.sh` in a Terminal in your logged-in GUI session (about 5 minutes, needs you at the Mac; do not run it over ssh). It creates two scratch keychains under `scratch/interactive` (your login keychain and search list are never touched), then pauses at each step with a banner naming the exact button to click in the macOS Keychain dialog: P1 **Deny**, P2 **Allow** (once), P3 **Always Allow**, P4 no banner (hands off; records whether signing is now silent), P5a/P5b **Deny** (`security find-generic-password -w` and `security export` from other processes). If the dialog asks for a password, type the one printed in the banner (the scratch keychain's random password). Each step waits up to 90 s. At the end it prints one `OBSERVED` line per step, writes `evidence/run-interactive.txt`, and deletes the scratch keychains and files (also on Ctrl-C).

Question: is "registry HMAC key in a Keychain item restricted to binaries signed by a locally generated self-signed identity + terminal confirmation of each new approval key" adequate for v1? Run: `bash spikes/04-bridge/keychain/run-selfsigned.sh` (transcript `evidence/run-selfsigned.txt`; same method and safety as above: scratch keychain by absolute path, search list unchanged before/after, interaction disabled for reads, every possibly-prompting step time-limited; exit 124 = still waiting on a prompt). Identifier used: `com.gentle-remote.host`.

### Verdict: **ADEQUATE for v1 against the stated threat (a same-user process that does NOT hold/use the signing key), with one residual risk that is not closed by this design: any same-user process can run `codesign` with the local key silently and then read the registry key.** Steps 1-3 confirmed; step 4 is the residual risk and its mitigation was only half verified (see 4).

| # | Test | Result |
|---|---|---|
| 1a | Cert A (self-signed, EKU codeSigning) signs `gr-a`; item created by it; DR = `identifier "com.gentle-remote.host" and certificate leaf = H"f2353c0a…"` (A's SHA-1) | A-signed binary **reads, no prompt** |
| 1b | Rebuild (new cdhash) re-signed with A, same path | **reads** |
| 1c | Rebuild of unchanged source, re-signed with A | **reads** (same A-signed copy at another path also reads: trust is by requirement, not path) |
| 2 | Cert B (different self-signed), impostor, SAME identifier, own path | **denied**, -25293 (errSecAuthFailed) |
| 2b | B-signed impostor placed at the trusted path (replacing the file) | **denied**, -25293; legit restored reads again |
| 3 | Ad-hoc impostor, same identifier (own path and at trusted path) | **denied**, -25293 |
| 4a | Impostor signed with A's private key via plain `codesign` (key imported with `-T /usr/bin/codesign` + partition list `apple-tool:,apple:`) | `codesign` **signs silently** (exit 0, no prompt); the impostor **reads the registry key silently** |
| 4b | Same via a non-codesign process (`security cms -S`) | **not testable**: `security` could only find the identity if the keychain is on the search list, which this spike must not change; **unproven either way** |
| 4c | Key imported WITHOUT `-T codesign` and without the apple-tool partition (cert C) | `codesign` **blocks on a user prompt** (still waiting after 10 s, killed, exit 124): this ACL forces a prompt for every signing use |

Notes:
- "Denied" in 2/3 is with user interaction disabled (-25293, the same class that blocked the `security` CLI on a prompt in the first experiment). In an interactive run these callers would likely show a Keychain prompt, so the ACL is a speed bump the user could click through ("Always Allow" adds the impostor), not a wall. The registry reader must therefore treat the item as inaccessible (fail closed) and must call with interaction disabled, as `kc read` does.
- The 2/3 results mean a different cert or no cert cannot read the item without the user's help, even when it copies the identifier.
- The ACL dump (`security dump-keychain -a`) lists the key entries for A and the item entry; the item's application list is bound by requirement, not shown by name.

### What the residual risk is (step 4)
With a key that `codesign` may use without prompting (what `-T /usr/bin/codesign` + the partition list gives, the usual way to make scripted signing work), any same-user process runs `codesign -s <A>` on any binary and obtains a binary that satisfies the item's requirement. Keychain access then needs no click. 4c shows the fix: do not grant `codesign`/apple-tool access to A's private key; every signing then prompts (user confirms, usually only at release/update time).
- The production design cannot make this fully safe: if the app re-signs itself or updates are signed on the user's Mac, the key must be usable at that time; a prompt-per-use key is a UI confirmation, which a same-user attacker with screen/accessibility access or a social-engineering click can still pass.
- Cleaner option: after the first `create`, the setup flow does not need the private key any more at runtime (the running binary only needs the *certificate requirement*). So the setup flow can sign the binary, create the item, and then **delete the private key (keep only the certificate)**. Updates then require creating a new identity and a terminal-confirmed re-key flow. This turns the residual risk into "re-key on every update", which may be too costly; the owner should choose between (i) key kept with prompt-per-use ACL (4c), (ii) key deleted after install (re-key on update).

### What the production setup flow must do
- Generate cert A at first setup: RSA/EC key, self-signed, `keyUsage=digitalSignature`, `extendedKeyUsage=codeSigning`, long validity (see expiry), CN unique per install (e.g. include a random id) so it never collides with other tools. Keep the key in a **dedicated keychain file** (not the login keychain), created by the host, or in the login keychain with a per-use-prompt ACL (no `-T codesign`, no `set-key-partition-list` for apple-tool), per 4c. If a dedicated keychain is used, its random password must be stored where a same-user impersonator cannot read it silently; the obvious candidate (not tested here) is a password item in the login keychain whose ACL names only the host binary.
- Sign the release binary with A, then create the HMAC item **from the signed binary** with the ACL naming only itself (`kc create`); never `SecKeychainItemSetAccess` afterwards (it hangs in securityd, first experiment).
- Do not add A to any trust settings (`security add-trusted-cert`): the ACL does not need a trusted chain (`CSSMERR_TP_NOT_TRUSTED` is fine), and adding trust would change the user's trust store.
- Renewal/expiry: the ACL records only A's certificate **hash**, not its validity. An expired cert still satisfies the existing requirement (macOS does not enforce expiry of the signer for local ACLs, not run here with an expired cert: **untested**), but `codesign` signing with an expired cert fails. Plan: long validity (10 years), a warning when < 90 days; renewing means a *new* certificate = new hash = existing item no longer matches, i.e. a **re-key flow** (new item, re-MAC registry, terminal-confirm every device again or carry over via the old binary's explicit migration step).
- If A (key or cert) is deleted: already signed binaries keep working (the requirement hash is baked in the item ACL), but the next update cannot be signed with the same identity; fall back to re-key. If the item itself is deleted: registry cannot be verified; fail closed and re-pair with terminal confirmation.
- A rebuilt, A-signed binary is accepted without prompts (1b, 1c), so a normal update flow works as long as the key still exists.
- Distribution to other Macs: the binary is self-signed and not notarized, so Gatekeeper warns; each Mac generates its own cert at setup (setup must build/sign locally or re-sign a downloaded unsigned/ad-hoc binary on install). Official signed releases remain unavailable (owner decision L7).

### Residual risks to list for v1
1. Same-user process that can use A's signing key (4a). Mitigated only by a prompt-per-use key ACL (4c) or by deleting the key after install.
2. User clicks "Always Allow" for a rogue binary; the ACL is not a wall against a deceived user.
3. Code injection / debugging of the legit process (hardened runtime needs a proper signature; self-signed binaries can enable it with `codesign -o runtime`, **not tested**).
4. Legacy `SecKeychain*` API only; deprecated.
5. Keychain unlock state: reads fail when locked (use distinct handling).
6. Fail closed on any verification failure; terminal confirmation of every new approval key remains required, and the registry file itself can still be deleted/rolled back by the same user (detect via a monotonic counter inside the MAC'd payload).

### Gaps / not run
- `security cms -S` and other non-codesign signers (4b): untested because that requires the scratch keychain on the search list.
- Expired certificate behaviour, hardened runtime, interactive prompt wording and "Always Allow" outcome.
- Login-keychain behaviour. Scratch files from this run under `scratch/` (git-ignored: `bin2/`, `gr-local-{A,B,C}.{crt,material,p12}`, `msg*.cms|txt`) remain for the parent to delete (no deletion allowed to me); the scratch keychain is deleted.

## Owner-attended run 1 (2026-12-03): inconclusive for the Deny paths
Transcript: `evidence/run-interactive-1-enter-as-allow.txt` (scratch password redacted).
- Real dialogs appeared: P1 waited 61 s and P5a 37 s for the owner. Both dialogs had a **password field**. The owner typed the printed password and pressed **Enter**, which triggers the default button (**Allow**), so both steps were effectively *Allow*, not the *Deny* the banners asked for.
- After P1's Allow, every later `codesign` signing with cert A (P2, P2b, P3, P4) was silent, and the A-signed impostors read the registry key.
- P5b: `security export` wrote cert A's private key as PKCS12 **with no dialog at all**. This is likely because `security import` adds `/usr/bin/security` to the key's ACL, so the "restrictive" import was not restrictive for `security`.
- Conclusions so far:
  1. The per-use prompt exists, but its default action is **Allow**. Enter-to-confirm makes click-through trivial: a real residual risk.
  2. Production must never create the key or the item through the `security` CLI. The ACL must be set by the host binary at creation, and the `security` tool must be excluded.
  3. Whether **Deny** blocks, and whether a single **Allow** or only **Always Allow** persists, are **not yet observed**. Run 2 must click Deny with the mouse.
- The EPIC-1 M2 gate stays **open**.

## Owner-attended run 3 (2026-12-03): gate answers
Transcript: `evidence/run-interactive-3-mouse.txt` (scratch password redacted). The owner confirms that dialogs appeared and that each banner's button was clicked with the mouse.
- **P1 Deny, P2 Allow, P2b, P3 Always Allow, P4:** every `codesign` with cert A's key failed in 0–2 s with `errSecInternalComponent`, **including after Allow and Always Allow**. With the restrictive import (no codesign trust, no `apple-tool:` partition), the partition list blocks `codesign` from using the key at all; user approval does not override it. The impostor was never signed, and it could not read the registry key (exit 124 = killed or timed out).
  - Good: a same-user process **cannot silently sign an impostor through codesign**, and Always Allow does not open a silent path.
  - Consequence: our own update signing cannot use this keychain either. Releases must be signed through a separate path.
- **P5a Deny:** `security find-generic-password -w` on the registry HMAC item was **refused** (exit 128, no secret printed). Deny blocks a foreign reader of the registry key.
- **P5b (the open hole):** `security export` wrote cert A's **private key** as PKCS12 in 0 s, **with no dialog at all**. Because `security import` puts `/usr/bin/security` on the key's ACL, any same-user process can run `security export` against that keychain, take key A, sign an impostor on its own, and then read the registry key.
- **Verdict:**
  - Deny works.
  - Always Allow does not create a silent signing path.
  - The design as specified is **not adequate**: the signing key must not be exportable.
- **Required change, a new gate condition:**
  - Production must never create or import key A with the `security` CLI.
  - The host binary generates key A itself through the Security framework, with `kSecAttrIsExtractable = false` and an ACL naming only itself.
  - Alternatively, the key is discarded after signing and the registry is re-keyed on each update.
  - A follow-up check must show that `security export` of that key fails. Until then, the **EPIC-1 M2 gate stays open**.
