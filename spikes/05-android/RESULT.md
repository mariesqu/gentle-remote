# Spike 5 — Android Keystore, Expo feasibility, mobile coupling, pairing (T7, S5 + S8 spike 5)

Device: Samsung SM-A226BR, Android 13 (SDK 33), serial <device-serial>, hardware keystore (KeyMint 4, TEE), no StrongBox. Orca pin 8e2fc87 (`spikes/.upstream/orca`, read-only).

## Summary of verdicts

| # | Question | Verdict |
|---|---|---|
| 1a | Algorithms: Ed25519 vs P-256 in Android Keystore | P-256 is hardware-backed (TEE). Ed25519 *exists* in the API on this device but is **software-backed** (keystore2 software KeyMint). |
| 1b | Per-use auth-bound key, `KeyInfo`, no-auth sign fails | **GO** (observed on device) |
| 1c | Sign after BiometricPrompt + host (Node) verification of a device signature | **NOT PERFORMED** (human not available; see Gaps). Mechanism proven up to the prompt; host verifier proven only by script self-test. |
| 2 | Expo feasibility | **GO (paper + source check)**, local Expo module, est. 3–5 dev-days for Android |
| 3 | Mobile coupling | **GO**: zero `src/main` runtime imports in `mobile/app` and `mobile/src` |
| 4 | Pairing wire | **GO**: host-side confirmation needs no wire change; key registration fits as an application-layer RPC after the handshake |
| S5 fallback | "Expo cannot create a user-authentication-bound Keystore key => v1 without remote approvals" | **Not triggered**, with one open gap: the sign-after-auth step (1c) was not exercised on the device. The key is created, hardware-bound and auth-gated (observed); the remaining risk is the human-presence step. |

Short answer to "Orca-compatible Ed25519 or separate P-256?": **use a separate ECDSA P-256 approval key** (hardware, TEE). Reasons: Ed25519 is not TEE-backed here; the Orca device-key flow is not used by the phone anyway (see Q4); a P-256 approval key is also the only algorithm iOS Secure Enclave offers (from Apple documentation, not verified here), so it is the single cross-platform choice.

## Build approach (Q1 prerequisite)
No Gradle is installed, and a Gradle/Expo native build is far heavier than needed to answer a Keystore question, so the harness is a **plain-SDK Java app** built with `aapt2` + `javac` + `d8` + `zipalign` + `apksigner` (`build.sh`). It uses only framework APIs (`android.security.keystore`, `android.hardware.biometrics.BiometricPrompt`), `minSdk 30` (needed for `setUserAuthenticationParameters`), `debuggable` so evidence can be read with `run-as`. Package `com.gentleremote.spike5`. Scratch/build output: `build/` (git-ignored).

Commands:
```
bash spikes/05-android/build.sh                       # -> build/spike5.apk
adb install -r spikes/05-android/build/spike5.apk     # no on-device approval dialog was needed
adb shell am start -S -n com.gentleremote.spike5/.MainActivity --es cmd <algos|gen|info|signnoauth|signbio|signctl|clear> [--es key ed25519]
adb exec-out run-as com.gentleremote.spike5 cat files/evidence.log
```
Files: `app/AndroidManifest.xml`, `app/src/com/gentleremote/spike5/MainActivity.java`, `build.sh`, `run-bio.sh` (human-step wrapper, 120 s cap, records "not performed"), `verify/{verify,attestation,selftest}.mjs`, `scan/closure.mjs`, `evidence/*`.

---

## Q1 — Keystore

> "whether Expo can create and use an Android Keystore key that requires user authentication (needed for host-verifiable approvals and signed prompts)" (S5); "can an Android Keystore key with per-use user authentication produce Orca device-proof signatures (Ed25519) or must the approval key be a separate ECDSA P-256 key" (S8, spike 5).

### 1a. Algorithm support (evidence: `evidence/run1-evidence.log`, command `--es cmd algos`)
- `EC` + `secp256r1`: OK. `secp384r1`: OK.
- `EC` + `ed25519` / `Ed25519` (ECGenParameterSpec): **generates**; public key OID `1.3.101.112`, X.509 44 bytes. Supported-curve list printed by the platform: `[ed25519, p-224, p-256, p-384, p-521, prime256v1, secp224r1, secp256r1, secp384r1, secp521r1, x25519]`.
- `curve25519` (the name in the task text): **FAIL** `InvalidAlgorithmParameterException: Unsupported EC curve name: curve25519. Supported: [...]`. `KeyPairGenerator.getInstance("Ed25519"|"EdDSA", "AndroidKeyStore")`: **FAIL** `NoSuchAlgorithmException: no such algorithm: Ed25519 for provider AndroidKeyStore` (the key type is reached only through `"EC"` + curve name; signing works via `Signature.getInstance("Ed25519")`, provider `AndroidKeyStoreBCWorkaround`).
- X25519 (`EC` + `x25519`, or `XDH`): OK (key agreement, not signing).
- StrongBox request: **FAIL** `StrongBoxUnavailableException ... Requested security level (likely Strongbox) is not available ... ErrorCode(-68)`; `hasSystemFeature(strongbox_keystore)=false`.

Correction to the premise "Ed25519 is NOT generally available": on this Android 13 device it is *available as an API*, but see 1b for where it lives.

### 1b. Keys, `KeyInfo`, attestation, no-auth failure (evidence: `run2-ed25519.log`, `run3-keyinfo.log`, `run1-evidence.log`)
Key spec for both: `PURPOSE_SIGN`, `setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)`, attestation challenge set.

| | P-256 `approval_p256` | Ed25519 `approval_ed25519` |
|---|---|---|
| `KeyInfo.isInsideSecureHardware` | **true** | **false** |
| `KeyInfo.getSecurityLevel` | **TRUSTED_ENVIRONMENT** | **SOFTWARE** |
| `isUserAuthenticationRequired` / validity | true / 0 s (per-use) | true / 0 s (per-use) |
| `isUserAuthenticationRequirementEnforcedBySecureHardware` | **true** | **false** |
| Attestation (parsed with `verify/attestation.mjs`) | version 3, attestationSecurityLevel **TrustedEnvironment**, keyMint v4 TrustedEnvironment, chain of 4 (TEE root) | version 200, **Software** / **Software**, chain of 3 rooted at "Android Keystore Software Attestation Root" |
| Sign without auth | `initSign` OK; `sign()` fails: `SignatureException: android.security.KeyStoreException: Key user not authenticated (internal Keystore code: -26 ... In get_auth_tokens: No operation auth token received. Error::Km(ErrorCode(-26)))` | identical failure |

So the per-use auth gate works, and the requested no-auth failure is recorded. The P-256 key is hardware-bound with the auth check enforced in the TEE; the Ed25519 key lives in keystore2's software KeyMint (auth still enforced, but by a normal-world process, so root/keystore compromise exposes it). That alone rules out Ed25519 for the "host-verifiable approval" trust claim.

`invalidatedByBiometricEnrollment=false` was reported: the key does not die on new enrollments (it is created with `AUTH_DEVICE_CREDENTIAL` in the mix; with credential allowed Android does not tie the key to the biometric set).

### 1c. Sign after BiometricPrompt, host verification — NOT PERFORMED
- `canAuthenticate` observed on the device: `BIOMETRIC_STRONG=11 (NONE_ENROLLED)`, `BIOMETRIC_WEAK=11`, `DEVICE_CREDENTIAL=0 (SUCCESS)`; `dumpsys fingerprint/face` show 0 enrolled templates for user 0 although both sensors exist (fingerprint sensor strength 15 = STRONG). So the authentication available on this phone is the **device PIN/pattern**; the "fingerprint + face" in the brief are present as hardware but not enrolled for user 0. The prompt was therefore configured for `BIOMETRIC_STRONG | DEVICE_CREDENTIAL`, which the spec supports on API 30+ with a `CryptoObject`.
- Attempt 0 (`evidence/run3-attempt0-bio-p256-nohuman.log`): prompt shown while the phone was locked/dozing: `BIO_RESULT ERROR code=10 (USER_CANCELED)`. Nobody unlocked it.
- Attempt 1 (`evidence/run4-attempt-adb-unauthorized.log`): the adb link dropped and the phone returned as `unauthorized` (needs the on-device "Allow USB debugging" dialog). Four parent notifications were sent (three with a ≤120 s wait each); no response; `adb get-state` stayed `unauthorized`. Recorded: **BIO_RESULT NOT_PERFORMED**.
- Consequences: no biometric/PIN-authorised signature exists, so "export and verify a produced P-256 signature in Node" has **not** been shown with device data. What exists: `verify/verify.mjs` (Node `crypto.verify`, ECDSA P-256/SHA-256, DER signature, X.509 SPKI public key, with a tampered-message negative) and `verify/selftest.mjs` proving the script plumbing with a Node-generated key (`HOST_VERIFY_OK`, tampered rejected). The device exports DER signatures and SPKI keys in exactly these formats (`getEncoded()` prints SPKI; JCA `SHA256withECDSA` emits DER), so the remaining risk is low, but it is unobserved.
- To complete (≈1 min of human time): `bash spikes/05-android/run-bio.sh p256 spikes/05-android/evidence/run5-bio-p256.log` then `node spikes/05-android/verify/verify.mjs spikes/05-android/evidence/run5-bio-p256.log PUBKEY_SPKI_B64` (needs the phone unlocked, adb re-authorised, PIN entered). Because `run-bio.sh` clears the log first, run `--es cmd info` afterwards if `PUBKEY_SPKI_B64` is missing from the log. `signctl` (a *non-auth* control key, no approval value) is also implemented and can prove the DER/SPKI export format without a human once adb is authorised again.

### Go/no-go Q1
- Approval key = **separate ECDSA P-256, TEE, per-use auth (`AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL`, timeout 0)**: **GO on creation, gating, hardware level and attestation (observed)**; **sign-after-auth: gap**.
- Orca-compatible Ed25519 device-proof key in Keystore: **NO-GO** for the approval role (software-backed here; also not needed, see Q4).
- S5 fallback condition ("Expo cannot create a user-authentication-bound Android Keystore key"): **not met** — the key class exists, is hardware-bound and auth-gated. Not fully closed until 1c is run once with a human.
- Design notes: Keystore authenticates the *user*, not the *message*. The message is supplied by the app, so the UI must show exactly what is being signed (the harness puts the message in the prompt description); the signed bytes must carry the S8 domain tag and bridge-issued nonce. Attestation can optionally be sent at registration so the host can pin "TEE + user-auth-required + P-256" (attestation chain verification against Google roots not done here).
- Samsung/version specifics: tested on one device; per-use auth with `DEVICE_CREDENTIAL` plus a `CryptoObject` needs API 30+ (below that only strong biometrics). App `minSdk` for Gentle must be ≥ 30 or approvals degrade on older phones.

---

## Q2 — Expo feasibility

> "whether Expo can create and use an Android Keystore key that requires user authentication"

- Pinned app: `mobile/package.json` has `expo ~58.0.22`, `react-native 0.88.1`, `expo-modules-core ~58.0.29`, `expo-dev-client`, `expo-build-properties`; native code is **prebuilt** (`expo run:android`; no committed `android/`).
- Custom native modules are already used and autolinked: `mobile/modules/*/expo-module.config.json`, six local modules, Android ones in Kotlin (`orca-play-store-presence`, `orca-gzip-utf8-codec`, `orca-mobile-web-shell`; layout: `android/build.gradle`, `src/main/java/expo/modules/<name>/*Module.kt`, `src/index.ts`).
- Config plugins are used: `mobile/app.json` plugin list including local `./plugins/android-*.js` (e.g. `plugins/android-release-signing.js` uses `withAppBuildGradle`). So an Android Keystore module and a manifest/permission plugin follow existing patterns.
- Existing modules do not touch Keystore (`rg -i keystore` over `modules` and `plugins` only hits the signing plugin). `expo-secure-store` (used with `WHEN_UNLOCKED_THIS_DEVICE_ONLY`) wraps an AES key and stores secrets; it does not expose a signing key.
- Options (library capabilities from memory, not re-verified): (a) **local Expo module** (recommended): Kotlin, ~150–250 LOC using the same calls as `MainActivity.java` (generate key, `getPublicKey`, `sign(message)` behind `android.hardware.biometrics.BiometricPrompt` or `androidx.biometric`, `deleteKey`, `getAttestation`), plus `src/index.ts` typings and a small config plugin for `USE_BIOMETRIC`; `ReactActivity` is a `FragmentActivity` so either prompt API works. (b) Community `react-native-biometrics` (creates/uses a Keystore keypair behind a biometric prompt; EC support and `DEVICE_CREDENTIAL` fallback must be verified) — saves effort but adds an unaudited dependency in a security-critical path; (c) `expo-local-authentication` alone is not enough (no key).
- Effort estimate (Android only; iOS Secure Enclave counterpart is separate): 3–5 dev-days for module + JS wrapper + tests on two devices; iOS adds ~2–3 days (Secure Enclave P-256, `LAContext`). Not built here (a native Expo build of the pinned app was not attempted: it needs Gradle/NDK/pnpm install of ~100 deps; the plain-SDK harness answers the Keystore question directly).

**Go**: feasible with a local Expo module; no Orca change needed beyond adding our module/plugin to our own fork of the mobile app.

---

## Q3 — Mobile module coupling

> "Which Orca mobile modules ... build standalone in a fresh Expo app"; audit pass 3: "`mobile/app` and other `mobile/src` areas were not scanned."

Commands (from `spikes/.upstream/orca/mobile`):
```
rg -n -e "(from|import\(|require\()\s*['\"][^'\"]*(src/main|/main/)" app src modules packages rpc-foundation plugins scripts web-entry
node spikes/05-android/scan/closure.mjs <orca> mobile/app,mobile/src/transport/encryption,...   # transitive import closure (regex-based; type-only imports skipped)
```
Findings (`evidence/scan-closure*.json`):
- Only **two** textual imports of `src/main` exist in all of `mobile/`: `src/transport/rpc/direct-socket-framing.test.ts:4` (a test importing `DesktopMobileE2EEV2Session`, useful as a cross-check, test-only) and `src/notifications/mobile-notifications.ts:20` (`import type` of `MobileNotificationDispatchEvent`, type-only, erased at build). `plugins/*.js` and `app/` only mention `src/main` in comments/strings.
- Transitive closure of `mobile/app` (2062 files: 1257 under `mobile/`, 805 under `src/shared`): **0 files under `src/main` or `src/renderer`**. Same for each transport root. Everything the phone needs from the host side lives in `src/shared/*` (copy/vendor those with the pinned SHA and licence notice).
- **Correction to audit pass 3**: modules with the audit's "missing" names or equivalents DO exist at this pin: `mobile/src/pairing/mobile-relay-pairing-journal*.ts`, `mobile-relay-pairing-recovery.ts`, `pairing-ticket-exchange.ts`; `mobile/src/transport/connection/mobile-endpoint-supervisor*.ts`; plus `mobile/src/transport/relay/mobile-relay-direct-upgrade-journal.ts` and `mobile-relay-reconnect-controller.ts`. The spec S5 text ("found no modules named 'pairing journal' or 'connection supervisor'") should be corrected.
- Closure sizes / external deps (regex noise from comments removed by hand):
  - `transport/encryption` (13 files; closure 31: 15 mobile + 16 shared): `@noble/hashes`, `tweetnacl`, `zod`, `fflate`, `expo-crypto`, `expo-modules-core`, `react-native`, `@react-native-async-storage/async-storage`. Native libsodium is reached through `NativeModules.Libsodium` in `paired-e2ee-native-bindings.ts` (package `react-native-libsodium@1.7.0`), so a standalone Expo app needs that native module (dev client, not Expo Go).
  - `transport/rpc`: closure 185 (75 mobile + 110 shared); adds `i18next`.
  - `transport/relay`: closure 212; adds `expo-secure-store`.
  - `transport/connection`: closure 460, drags in `react`, `expo-network`, `expo-notifications`, `expo-file-system` — the reconnect/endpoint supervisor is wired to app state.
  - `host-credentials` (5 files, no shared deps): `expo-secure-store`, `async-storage`, `zod`.
  - `pairing`: closure 232, touches UI (`react-native-reanimated`, `lucide-react-native`) via `pairing-visuals.tsx`.
- Reusable for Gentle (candidate, subject to a real standalone build, not done here): `transport/encryption/*` (v2 client session, physical channel, framing, host latch), `transport/rpc/*` framing/operations, `transport/relay/*` (connect URL, credential selection/rotation, reconnect controller, direct-upgrade journal), `host-credentials/*` (keychain store), `pairing/mobile-relay-pairing-journal*`, `pairing-ticket-exchange.ts`. Orca-UI-specific (do not take): everything in `mobile/app` (expo-router screens), `accounts`, `agent-history`, `automations`, `bots`, `browser`, `files`, `home`, `host-screen`, `new-workspace`, `source-control`, `tasks`, `terminal`, `worktree`, `mobile-web-shell`, `components`, `theme`, `i18n`. Gentle needs its own screens and a Gentle RPC schema.
- Not done: a real standalone Expo build/typecheck of the reused subset (that is the (0B) "validate standalone build" gate; the import-closure result is necessary, not sufficient).

**Go** for the import-coupling question (no `src/main` dependency); standalone build still to be run in EPIC-1.

---

## Q4 — Pairing wire

> "whether host-side pairing confirmation needs any wire change; ... can the approval public key be registered at the application layer as the first message over the freshly established E2EE v2 channel, so the Orca pairing wire stays unchanged?"

From source (pinned 8e2fc87):
- Pairing offer (`src/shared/remote-runtime/pairing/mobile-relay-pairing-offer.ts`): QR fields `v, endpoint, deviceToken, publicKeyB64, scope?, relay{...}, hostDescriptor?`; the host mints the registry row at offer creation. There is **no** pending/confirm state: `rg -i "confirm|approv|consent"` over `src/main/runtime/rpc/server/pairing` and `methods/pairing` finds nothing relevant (only a comment on delegated phone offers).
- Handshake messages: `e2ee_hello` → `e2ee_ready` → sealed `e2ee_auth` → `e2ee_authenticated` (`mobile/e2ee/e2ee-channel.ts`, `mobile-e2ee-auth-validation.ts`). Auth is the **bearer device token** (`{type,v:2,transcriptHashB64,deviceToken}`); the Ed25519 `device-key` auth shape exists, but `rg "deviceProof|devicePublicKey|DeviceKey" mobile/src mobile/app` returns **nothing**: it is used by the web/desktop runtime clients (`src/renderer/.../web-runtime-device-key-migration.ts`), not by the phone. So the "Orca device-proof key on the phone" does not exist at this pin.
- After the channel is authenticated, the phone already performs application-layer RPCs: `mobile/src/pairing/pairing-ticket-exchange.ts` sends `pairing.exchangeTicket {deviceToken}` only if the host status advertises capability `PAIRING_TICKET_EXCHANGE_RUNTIME_CAPABILITY`; otherwise it silently keeps the scanned token. Same pattern: `pairing.registerDeviceKey` (`device-key-capability.ts`, strict zod params for a 32-byte Ed25519 key, so a P-256 key does **not** fit that method).
- Conclusion:
  1. **Host-side confirmation needs no phone-side wire change.** It is host-local: our Rust host keeps the new device row in a *pending* state until the human confirms in the terminal, and (a) closes or refuses everything but a registration method for a pending device, or (b) answers authenticated status with a "pending" flag. The phone only has to tolerate a "not yet approved" state in its own UI (app change, not wire).
  2. **The approval public key can be the first application message over the established v2 channel**, e.g. a `gentle.registerApprovalKey {algorithm:"ecdsa-p256", publicKeySpkiB64, attestationChainB64?, label}` request, gated by a capability string in host status exactly like ticket exchange. That uses the sealed JSON request path that already carries RPCs; hello/ready/auth bytes, the QR offer, relay credentials and framing are untouched. The phone-side change is a new RPC call plus the Keystore module; against an unmodified Orca host the capability is absent and nothing is sent.
  3. The host should bind the key to the *connection*: the message arrives sealed under the session's keys, so the host knows which device row (token) it came from; to bind the key to the channel transcript the phone can sign `gentle-remote/v1/register` + transcript hash with the new key (proof-of-possession) — optional hardening needing a Keystore sign, i.e. one auth prompt at pairing.
- Caveat inherited from Orca: the QR carries a bearer token, so anyone who photographs the QR within its validity can open the channel. Pending state + terminal confirmation is what makes that safe for approvals.

**Go**: no wire change needed.

---

## Follow-ups
1. **Complete 1c once with a human present**: unlock phone, re-authorise adb, run `run-bio.sh p256 ...`, then `verify.mjs`. Also run `run-bio.sh ed25519 ...` only if the Ed25519 comparison is wanted (not required for the decision).
2. Enrol a fingerprint (outside this spike: device settings must not be changed by the spike) and re-run to see `BIOMETRIC_STRONG` success and the `authType` reported.
3. EPIC-1: decide on `minSdk 30`, key-invalidation policy (device credential removal deletes keys; re-register approval keys), attestation verification against Google roots, and a hash-bound approval UI.
4. Correct S5/audit pass 3 wording on missing "pairing journal"/"connection supervisor" modules.
5. Run the real standalone Expo build of the reused subset (EPIC-0B gate) before EPIC-1.

## Gaps and risks
- 1c not performed (see above); no on-device signature was produced or verified on the Mac.
- Single device/OS build; Keystore behaviour (software Ed25519, per-use auth) may differ on other OEMs.
- Q2/Q3 are paper + import-closure analysis (regex-based, native build not attempted; community library claims are from memory).
- Cleanup: app `com.gentleremote.spike5` was installed; the final `adb uninstall com.gentleremote.spike5` could not run because adb reported the phone `unauthorized` (see the last section update if later resolved). Keystore entries (`approval_p256`, `approval_ed25519`) are removed with the app. Scratch: `spikes/05-android/build/` (git-ignored; contains a throwaway debug keystore for the APK).

## Run 5–7 (2026-12-03, owner present): Q1 closed
- `bash run-bio.sh p256 evidence/run5-bio-p256.log`: the owner entered the device PIN; `BIO_RESULT SUCCESS authType=1` (device credential), then `SIG_DER_B64` was produced over `gentle-remote/v1/permission.respond|session=S1|epoch=1|device=D1|req=R1|decision=allow-once`.
- Per-use auth confirmed on device: a second sign after the same authentication failed (`REUSE_AFTER_AUTH -> FAIL`, Keystore -26), and so did reusing the same Signature object.
- Host verification: `node verify/verify-host.mjs <log with approval_p256 PUBKEY + run5>` gives `HOST_VERIFY OK; tampered message -> REJECTED` (`evidence/run7-host-verify.txt`). The public key comes from the `approval_p256` block in `evidence/run6-keyinfo-after-bio.log`.
- `verify/verify.mjs` picks the last `PUBKEY_SPKI_B64` in a log, which can be the Ed25519 key, and then fails with `invalid digest`; `verify-host.mjs` must be given the approval key explicitly.
- The test app was uninstalled (`adb uninstall com.gentleremote.spike5` returned Success).
- **Q1 verdict: GO.** A user-authentication-bound, TEE-backed P-256 approval key signs only after per-use authentication, and the host verifies it. The S5 fallback is not needed.
