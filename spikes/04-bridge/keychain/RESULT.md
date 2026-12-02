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
