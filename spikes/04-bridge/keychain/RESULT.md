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

## Non-extractable key experiment (gate)
This answers the follow-up of run 3. Transcript of the unattended part: `evidence/run-gate-auto.txt` (reproduce: `bash spikes/04-bridge/keychain/run-gate.sh auto`). Code: `src/nx.rs` (Rust, raw Security.framework FFI, no custom crypto; the only hand-written part is ASN.1 framing of the certificate) and `swift/se.swift` (CryptoKit, only for the Secure Enclave blob probe). Scratch keychains only, passed by absolute path; search list identical before and after; both scratch keychains deleted with `security delete-keychain`. Every step that can show a dialog was cut at 10 s; a dialog was never answered, so **no Allow/Deny outcome is observed in this section**. Those need the owner (see the last paragraph). Binaries are ad-hoc signed (cdhash ACL), so "ACL = host binary" below means the cdhash of that build, not the cert-A requirement of the production design; the ACL mechanism is the same.

### Design A: key A created by the host, non-extractable
| Q | Verdict | Evidence |
|---|---|---|
| A1 generate in scratch keychain, ACL = self only, self-signed code-signing cert, forms an identity | **YES** | `nx a-gen`: `SecKeyCreateRandomKey` with `kSecAttrIsExtractable=false`, `kSecUseKeychain`, a `SecAccess` naming only the binary; TBS signed through `SecKeyCreateSignature` (ECDSA P-256/SHA-256); `SecCertificateCreateWithData` + `SecItemAdd` accepted our DER. `openssl x509` parses it (KU digitalSignature, EKU codeSigning, 2026-11 to 2036-11). `security find-identity -p codesigning` lists it (`CSSMERR_TP_NOT_TRUSTED`, which does not matter for the ACL). Full private-key ACL (`evidence/run-gate-auto.txt`, A1d, `security dump-keychain -a`): 3 entries. The entry holding `sign` (with decrypt, derive, export_clear, export_wrapped, mac) has `applications (1)`: only the host binary (`nx-a`, requirement = its cdhash), `don't-require-password`; the `encrypt` entry (public-key use) has no application list; `change_acl` has `applications (0)`. So the ACL for signing is self only, shown in the transcript and not just claimed. |
| A2 `security export` now fails | **YES, fails** | `-t identities`, `-t privKeys`, `-t all` (pkcs12) and `-t privKeys -f openssl`: all exit 1 with `security: SecKeychainItemExport: The contents of this item cannot be retrieved.`, no output file, no dialog. (Run 3: the same command on the imported key wrote the key in 0 s.) |
| A3 codesign with this identity; does it re-open silent impostor signing? | **Yes, it is a hard trade-off; no variant tested is both usable and safe** | See below. |
| A4 our binary signs itself | **Not feasible** | A Mach-O code signature (CodeDirectory, requirements, CMS blob) would have to be produced by us; macOS only offers `codesign`/`SecCodeSigner` (private) for that, so every signing is a `codesign` call that must be allowed to use key A. |

A3 detail:
- **Key A, ACL = host binary only (what A1 creates).** The creator signs without a prompt (exit 0). A different-identifier build of the same code is denied (-25293 errSecAuthFailed, interaction disabled). A byte-identical copy at another path signs (ad-hoc cdhash is the requirement). `codesign -s gr-gate-A` on an impostor did not finish in 10 s and a `SecurityAgent` dialog helper was running at the timeout (exit 124): `codesign` is not on the ACL, so it needs a human decision. The outcome of Deny, Allow and Always Allow for a **host-created** key was not observed (run 3 saw `errSecInternalComponent` for an *imported* key with the apple-tool partition withheld, which may differ).
- **Key A3, host also puts `/usr/bin/codesign` on the ACL at creation (`NX_TRUST`).** Export still fails (exit 1) and `codesign` signs an impostor **silently** (exit 0, 0 s, no dialog helper) with designated requirement `identifier "com.gentle-remote.host" and certificate leaf = H"…"`. A registry item created by a legit A3-signed `kc` was then **read silently** by that impostor (`read ok`, exit 0), while an ad-hoc impostor with the same identifier was denied (exit 1). This is the run-1 silent impostor result, now with a non-extractable key: **non-extractable does not protect against a signing oracle**; any same-user process can call `codesign` with the key.
- **Attempt to keep codesign on the ACL but behind the keychain passphrase** (`SecACLCreateWithSimpleContents` with selector `kSecKeychainPromptRequirePassphase`, `NX_CODESIGN_PW=1`). `security dump-keychain -a` still prints `don't-require-password` for the entry. Behaviour was **not stable**: codesign blocked on a dialog in 5 of 7 observations (including 3 of 3 in an isolated fresh keychain; the latest scripted run, after the driver fixes below, blocked: exit 124) and signed silently in 2 (one manual run, one earlier scripted run; same script as a blocking one). Do not rely on it. Even if it held, the passphrase of the dedicated keychain would be the new secret, and the partition-list route from L9 (`security set-key-partition-list -k <pw>`) is open to anyone who can read that password.
- **A conclusion (A4):** A can be non-exportable (A1, A2) **or** free of silent impostor signing only if codesign is NOT allowed to use the key silently, which then makes every release or update signing a Keychain dialog whose Deny/Allow behaviour is the click-through problem of runs 1 and 3. Not both with a fixed, non-interactive policy. The ACL stays a speed bump against a deceived user, not a wall.

### Gate driver fixes (review review-53f579195fc2b821), before the attended run
`run-gate.sh` and `nx.rs` were corrected; the auto transcript was regenerated with the fixed driver (same OBSERVED outcomes, except A3c which is the unstable item above):
- Dialog-helper reaping only kills `SecurityAgent`/`coreautha` PIDs that appeared after the current step started (PID baseline before each step); pre-existing helpers are never killed. In attended mode each step reaps its own new helpers and waits until none remain before the next banner; a stale helper is recorded in the transcript and summary.
- `nx b-gen/b-sign` mode `perm` (keychain-persistent SE key) was removed: without `kSecUseKeychain` it would target the default keychain. The earlier -34018 observation for `perm` below is from the previous run; it is no longer reproducible with this driver. The auto driver now runs nothing against the default keychain.
- The scratch keychain password is printed to the terminal only (never in the transcript) and redacted from captured output; `$HOME` is shown as `~` in the transcript.
- Labels: `a-gen` prints the trusted application list it passed to `SecAccessCreate`; A5 is labelled "other-identifier impostor (com.other.impostor)" (it is not a same-identifier test).
- MODE is validated first; the transcript goes to a temp file and replaces `evidence/run-gate-<mode>.txt` only if the run completes.
- `b-gen`/`b-sign` exit non-zero when verification is INVALID or the private key is unexpectedly exportable.

### Design B: Secure Enclave registry-write key with user presence
| Q | Verdict | Evidence |
|---|---|---|
| B1 ad-hoc Rust binary creates an SE P-256 key, `privateKeyUsage \| userPresence` | **YES for non-permanent keys; NO for keychain-persistent keys** | `nx b-gen`: `none`, `pku` (privateKeyUsage), `pku-up` (privateKeyUsage+userPresence) all created, public point 65 bytes; `SecKeyCopyExternalRepresentation(private)` refused (-4 errSecUnimplemented, token `com.apple.setoken`). Mode `perm` (`kSecAttrIsPermanent=true`) fails with **-34018 errSecMissingEntitlement** ("failed to add key to keychain"). With the app storing the key itself: `se gen` (CryptoKit `SecureEnclave.P256.Signing.PrivateKey(accessControl: [.privateKeyUsage, .userPresence])`) works from an ad-hoc binary with no entitlement, `dataRepresentation` is a 427-byte blob stored 0600; `se sign` re-creates the key from the blob. (`kSecAttrTokenOID`/`SecKeyCreateWithData` with a CryptoKit blob was not tried.) |
| B2 signing needs presence; verification needs only the public key | **Presence: yes (prompt requested, no silent signature). Verify: yes** | `userPresence` key, UI allowed, Rust and CryptoKit: both blocked until the 10 s limit with a `coreautha` dialog helper running (exit 124), no signature produced. With interaction disabled the blob path fails deterministically with `com.apple.LocalAuthentication` code **-1004** ("User interaction required") (exit 1). Keys without userPresence (`none`, `pku`) sign silently in about 4 ms and `SecKeyVerifySignature` with the public key alone returns valid, so **the presence flag is what protects the key**. Verification of a signature made with the presence-gated key was not run (needs a human to authenticate once; `se verify` is in the attended script). |
| B3 second same-user binary | **Cannot sign without the same prompt** | `se-imp` (same code, other identifier) given the same blob: no-UI path -1004; UI path blocks like the legit binary (exit 124, no signature file). The key never leaves the Enclave (export refused). The blob is **not bound to an app identity**: any same-user process that can read the blob file can request signatures, each needing the user's presence. |

**B4 conclusion.**
- B gives "each registry signature requires local user presence, and no same-user process can sign silently or extract the key", with no entitlement and no Developer ID (non-permanent or blob keys only; do not use `kSecAttrIsPermanent`). It works from an ad-hoc binary and does not depend on a stable code identity, so it does not need cert A for signing.
- Cost: Touch ID or the Mac password on **each pairing and revocation** (the prompt is the presence check; add `biometryCurrentSet` only if password fallback is not acceptable). It adds SE availability as a requirement (Apple silicon or T2, not Linux), blob loss means re-pairing, and the prompt cannot show what is being signed, so an attacker who can trigger the prompt can still ask for a click-through approval.
- **Not sufficient alone (open).** Verification only needs the public key, but the host must trust *which* public key. Creating an SE key without userPresence is silent (proved above), so a same-user attacker can make its own key, replace the registry and the public-key file, and be accepted unless the trust anchor (the registry public key or its hash) is itself tamper-evident. A cdhash-bound Keychain item holding that anchor, re-created with a presence-signed step whenever the host binary changes, would need no signing identity at all; **this is a hypothesis, not tested here**. Without such an anchor B only protects the *signing operation*, not the *registry*.

### Recommendation
- **Do not adopt A for the registry write path.** Non-exportable works (A1, A2), but cert-based access control then needs a signing oracle (codesign) the same-user attacker can use silently (A3b), or a prompt whose Deny/Allow outcome for a host-created key is still unobserved and whose passphrase-flag variant is unreliable. This is the run 1 versus run 3 tension and it does not resolve inside A.
- **Prefer B, conditional**: SE `userPresence` key (blob in a 0600 file, no entitlement) for registry changes, plus a tamper-evident trust anchor for its public key (hypothesis above) and the existing terminal confirmation of each new approval key. Close the anchor question with one more small spike before M2 is declared open; if it fails, fall back.
- **Fallback (needs owner sign-off as degraded scope):** approvals and signed commands stay terminal-only (S4 degraded scope).
- The M2 gate stays **open**: B still lacks an observed presence-gated signature and the anchor check; A's Deny/Allow behaviour on a host-created key is unobserved.

### Owner-attended steps still needed
Run in Terminal in your logged-in GUI session, at the Mac, about 5 minutes: `bash spikes/04-bridge/keychain/run-gate.sh attended`. **Mouse only, never press Enter or Return** (Enter triggers the default button; run 1). The script prints a banner for each step naming the exact button; each step waits up to 60 s and then moves on. If a dialog asks for a password it is the scratch keychain's random password printed in the banner. The steps: A1 Deny, A2 Allow, A3 Always Allow, A4 hands off (is codesign silent now?), A5 Deny (other-identifier impostor build uses the key through the Security API), A6 `security export` with prompts allowed, A7a Deny / A7b Allow (type password, then click) / A7c hands off for the passphrase-flag key, B1 Cancel, B2 authenticate with Touch ID (or Mac password, then click OK) and the script then verifies the signature with the public key alone, B3 Cancel (second binary, same blob). Output: `evidence/run-gate-attended.txt` plus an `OBSERVED` summary; the scratch keychains are deleted on exit. Leftovers under `scratch/gate/` (git-ignored; set `GATE_RM=1` to have the script remove it): binaries, throwaway certificates (`*.crt`), `se.blob`/`se.pub`, `msg.txt`. A `SecurityAgent`/`coreautha` helper may linger for a few seconds after a timed-out step; the script ends only those of the current user.

## Attended gate run (2026-12-03)
Transcript: `evidence/run-gate-attended.txt`. The owner reports clicking **Deny or Cancel on every dialog**, including the steps whose banner asked for Allow, Always Allow, or Touch ID. So every observation is a refusal path.
- Every step that prompted, failed closed: A1, A2, A3, A4, A5, A7a, A7b, A7c, B1, B2 and B3 all exit 1. No signature was produced and no impostor got signed.
- A6: exporting the non-extractable key is refused (exit 1, no file), with or without a dialog.
- A5: an other-identifier impostor cannot use the key.
- Every step left a dialog helper alive past the step. The driver detected it and killed it before the next banner (`STALE` lines), so no click could land on the wrong step.
- **Still unobserved, both positive paths:**
  - Design A: does Allow, or Always Allow, make later `codesign` silent?
  - Design B: does a presence-gated Secure Enclave key sign after Touch ID or the password? That is the one positive needed to adopt B.
- Gate status: **open**. Proven: refusals hold, and there is no silent path, for this run's choices. Still needed: one B2 run in which the owner approves with Touch ID or the password, then a verification of the signature. That, plus the registry public-key anchor spike, closes the gate for design B.

## B2 positive path (2026-12-03, owner-attended)
Evidence: `evidence/run-b2-approved.txt`. A Secure Enclave P-256 key with `privateKeyUsage | userPresence` was created by the ad-hoc `se` tool; no prompt appeared at creation. The key blob was reloaded with no prompt, and signing then waited for the owner's presence approval (`OK sign after 6.43s`). The signature verified with the public key only, without a prompt (`valid`).
**Design B is confirmed end to end:**
- Refusing the presence prompt yields no signature (attended run, B1/B2/B3).
- Approving it yields a valid signature (this run).
- The key cannot be exported (Secure Enclave).
Remaining for the M2 gate: the **registry public-key anchor**, which stops a same-user process from swapping in its own Secure Enclave key and public key. One small spike.

## Registry anchor (gate)
Question: Design B signs registry changes with a Secure Enclave key that needs user presence. A same-user attacker cannot sign with OUR key, but can silently create THEIR OWN SE key (no presence flag) and replace the stored public key and the registry. What makes the verifying key tamper-evident?

Code: `swift/anchor.swift` (Swift, CryptoKit + legacy SecKeychain ACL API, no custom crypto; ~300 lines). Driver: `run-anchor.sh`. Unattended transcript: `evidence/run-anchor-auto.txt` (`bash spikes/04-bridge/keychain/run-anchor.sh auto`, 0 MISMATCH lines). Same safety as the gate run: two scratch file keychains by absolute path (ad-hoc and self-signed variants), deleted with `security delete-keychain`; search list unchanged; every possibly-prompting step cut at 10 s; dialog-helper PID baseline (a helper that pre-existed the run, pid 42576, was reported and left alone); scratch password terminal-only.

**Protocol implemented (C2).** `registry.txt` = device list + a chain of records `{counter, prev = SHA-256 of the previous record, devices_digest, new_pubkey, sig}`. Every record is signed by the key that is current BEFORE it (genesis: by its own new key); a rotation record carries the new key and is signed by the OLD key. The host at every start (`verify`) checks the chain, the device list against the last record, the counter against the anchor, and that the record at the anchored counter has exactly the anchored digest. The anchor (C1) is `v2 head=<recordDigest> counter=<n>` where recordDigest = SHA-256 of the full canonical record (counter, prev, devices_digest, new_pubkey, sig), advanced after each verified change or rotation. Test keys had no `userPresence` (logic tests); the presence flag itself is shown by P0/P0b below and by the attended steps.

### C1: keychain anchor item (ACL = host binary only), ad-hoc (cdhash ACL) and self-signed cert A (requirement ACL)
Identical in both variants.
| Question | Observed |
|---|---|
| Host reads it silently | **Yes**, exit 0, interaction disabled. ACL dump: `applications (1)` = the host's cdhash / its cert-A requirement; `change_acl` has `applications (0)`. |
| Other-identifier binary (ad-hoc), or same identifier signed by cert B | **Denied**, -25293, no prompt possible with interaction disabled. |
| `security find-generic-password -w` | **Blocks on a SecurityAgent dialog** (exit 124 after 10 s). Not silent. |
| `security add-generic-password -U` (replace the value) | **SILENT, exit 0 in 0 s, no dialog; the value changed (21 bytes to 14 bytes, different hash).** The ACL does not protect writes. |
| Create a second item with the same service/account | Refused, -25299 duplicate. |
| `security delete-generic-password` | **SILENT, exit 0 in 0 s, no dialog.** The ACL does not protect deletion. |
| Can the host tell "missing" from "replaced by someone else"? | **Missing: yes** (`-25300`, host exit 10, fails closed). **Replaced by an attacker-only-ACL item: yes** (host read denied -25293, exit 11, fails closed). **Replaced by an item whose ACL names attacker AND the host binary: NO** (any process can put any path on an ACL; the host reads it silently, exit 0, nothing to see). |

Verdict C1: **speed bump and tamper evidence against careless replacement only.** Delete or in-place update is silent for a same-user attacker, and recreating the item with the host named on its ACL is silent. It cannot be the root of trust, but missing/denied are distinguishable and fail closed, so keep it as defence in depth. (The attacker-binary delete via the API was not run separately; the `security` CLI delete already succeeds silently.)

### C2: presence-bound chain
| Test | Observed |
|---|---|
| P0 genesis with a `userPresence` key, no UI | Refused, exit 20 (`com.apple.LocalAuthentication` -1004), no registry file and no anchor written. |
| P0b same with UI allowed | Blocks (exit 124 at 10 s, SecurityAgent helper present); nothing written while waiting. |
| T4 attacker adds a device to `registry.txt` without a signature | Refused, exit 7 (device list does not match the last signed record). |
| T5 rollback to an older valid registry | Refused, exit 8 (counter below anchor). |
| T6a/T6c attacker builds a complete registry with its OWN silent SE key (T6 setup exit 0, no prompt) and swaps registry + blob, anchor untouched | Refused: exit 8 when its chain is at a lower counter, **exit 6 (key does not match the anchor)** when its chain is at the same counter. Loud terminal banner each time. |
| T7 + attacker deletes the anchor | Refused, exit 4 (registry without anchor). |
| T8 + attacker creates its own anchor, ACL attacker-only | Refused, exit 5 (anchor unreadable). |
| T11 replace the key: append a record with the attacker's key as `new_pubkey`, signed by the attacker's key | Refused, exit 7 (**signature does not verify under the previous key; a key change needs the OLD key's signature**). |
| T12 legitimate rotation (old key signs the record carrying the new key) | Accepted; anchor advances; **old operator pin now mismatches** (exit 6): the operator must re-pin after a rotation. T12d: a stale anchor (old key, old counter) is accepted because the chain from the anchored key proves each step, then advanced. |
| T13 wipe EVERYTHING (registry, blob, anchor) | Host reports no registry, exit 3, fail closed, all devices unpaired (T13a, registry missing but anchor present, also exit 3 with its own message). |
| T14 re-pairing from nothing | Needs a controlling terminal (exit 9 with piped input and no tty, via `setsid`) and presence (exit 20 with a presence key and no human). The typed-confirmation code path (`fgets` from `/dev/tty`, must type the first 8 hex chars of the fingerprint) exists but was not exercised with a real tty. |

### Review finding R1-001 (blocker, fixed): anchor splice
First version anchored only (key fingerprint, counter) and the pin compared only sha(last pubkey). A same-user attacker could write its own genesis + records signed by its own silent SE key A, with the last record a rotation whose `new_pubkey` = the victim's public key and attacker devices: every record verifies under the previous key, and anchor and pin both matched the victim key, so verify exited 0 with attacker devices. **Fix:** the anchor and the C3 pin now identify the chain by its head recordDigest (each record already carries `prev` = digest of the previous record), so a spliced chain cannot reproduce the anchored digest. **T6d (the review's T13; renamed because T13 was taken):** the spliced chain, victim anchor and victim head pin intact: refused, exit 6 (anchored-record mismatch, chain itself valid, so exit 7 did not mask it), asserted with `ex`. The driver also now exits 1 when any MISMATCH occurs.

### C3: head-digest pin
The host prints `FINGERPRINT <head recordDigest, 8 groups> counter=<n> pubkey-fp=<sha256 of the current SE public key>` at every start (pubkey-fp is for humans only), and takes an operator-held expected head digest: mismatch exits 6 with a loud banner. The head digest changes on EVERY registry change and rotation, not just rotations (T3b, T12c): the operator/phone re-pins after each approved change. Also T9b below.

### The residual that C1+C2 do NOT close (T9)
T9: the attacker does a **full rogue re-setup without running the host**: writes its own chain, its own blob, and an anchor item with its key hash and an ACL naming itself and the host binary. The host **accepts it (exit 0)**. Locally this is indistinguishable from a legitimate first setup, because the host cannot verify that the genesis key had a presence flag (no SE attestation on macOS) or who created the anchor. This is more than "wipe everything": wipe-then-forge is silent and consistent. Only an out-of-band value catches it: T9b, the fingerprint the operator pinned at setup, refuses it (exit 6).

### Conclusion
- **Closes the gate: C2 + C3, with C1 as defence in depth.**
  - C2 makes any change of the registry key, device list or counter require a signature by the current key, which needs presence (P0/P0b, attended steps, earlier B2 run). Replacing key or registry without wiping the anchor is refused (T4, T5, T6, T11). Missing or foreign anchor fails closed (T7, T8, T13).
  - C3 is what catches the rogue re-setup (T9b), but only if the pin is NOT held in a user-writable file the attacker can also rewrite. It is a human check (the terminal banner, a note the owner keeps) or a **phone-side pin**.
  - C1 alone fails (silent update and delete, silent recreate with the host on the ACL); keep it because missing and denied states fail closed and it costs nothing.
- **Requirement for EPIC-1 (recommend, not tested here):** each paired phone stores the host registry head recordDigest AND counter at pairing (displayed at the terminal, confirmed there; pinning only the key is the R1-001 bug) and refuses a host whose registry does not contain the pinned record digest at the pinned counter, with later records chained from it by old-key signatures. Then a rogue re-setup yields a host no existing phone trusts. Also verify in EPIC-1 that an approval is accepted only through a relay channel and E2EE session created by the terminal-confirmed pairing, so a forged registry alone cannot approve anything.
- **Residual risks:** (1) the rogue re-setup above is detected only by a human or a phone; (2) an attacker who wipes state forces re-pairing (denial of service only, all devices unpaired, fail closed); (3) an attacker controlling the terminal, or tricking the owner into approving a presence prompt (the prompt does not say what is signed); (4) a blob copy lets anyone request a signature, but each one needs the owner's presence (B3); (5) the new key of a rotation is not proven by a countersignature in this spike (add proof of possession in production); (6) the SE key blob is not bound to an app identity; (7) legacy SecKeychain API; (8) anchor/registry write is not atomic here (a crash between the two is healed by T12d logic only for the forward case).
- **Operator cost:** Touch ID or Mac password for each pairing, revocation and rotation (one prompt per registry change); the terminal confirmation (type 8 hex chars) at setup; keep the printed fingerprint; re-pin after a rotation; after a wipe, re-pair every device. SE hardware (Apple silicon/T2) required.

### Owner-attended steps (optional, none required for the verdicts above)
The unattended run covers the logic with presence-less test keys, and presence behaviour with the Secure Enclave key only at genesis (refusal and block). The real-key `change` and `rotate` presence behaviour is covered only by the attended script. Run in Terminal in the GUI session, about 2 minutes: `bash spikes/04-bridge/keychain/run-anchor.sh attended`. **Mouse / Touch ID only, never Enter.** Each step waits up to 60 s. AT1 authenticate (setup, genesis signature), AT2 authenticate (add `phoneA`), AT3 **Cancel** (a change that must not be signed; the registry must stay byte-identical), AT4 authenticate (rotation signed by the old key). AT5/AT6 need no human (verify after rotation; a process with the blob and no human is refused with exit 20). The terminal confirmation is auto-given in this script because typing it needs Enter. Output: `evidence/run-anchor-attended.txt` (not yet produced). Leftovers (git-ignored): `scratch/anchor/` (binaries, throwaway test certs with their private keys, `run-<pid>/` state dirs) and `scratch/dev/`; set `ANCHOR_RM=1` to have the script remove `scratch/anchor`.
