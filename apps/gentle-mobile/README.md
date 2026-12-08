# Gentle Mobile

Android Expo **development client**, not Expo Go. The startup self-check opens no network connection; debug pairing only connects after you tap **Connect**. It checks that the Orca transport, E2EE, credential, pairing and reconnect modules load, then encrypts and decrypts a local fixture through the native libsodium API. The screen shows `PASS` or `FAIL`; Android logs `Gentle Mobile self-check PASS` or `Gentle Mobile self-check FAIL`.

## Build from this directory

Use Node 24, pnpm, a JDK and the Android SDK (including the NDK and CMake for native libraries). Set `ANDROID_HOME` and `JAVA_HOME` to your toolchain paths.

```sh
pnpm install --frozen-lockfile
pnpm typecheck
npx expo prebuild --platform android
(cd android && ./gradlew assembleDebug -PreactNativeArchitectures=arm64-v8a)
```

Use `pnpm start --localhost` for the debug client's JS bundle. With an ARM64 emulator running and selected in adb, install `android/app/build/outputs/apk/debug/app-debug.apk`, run `adb reverse tcp:8081 tcp:8081`, and open the local Metro project from the dev launcher. Read the result with `adb logcat -d -s ReactNativeJS`. The debug client is not the offline distribution build. Generated `android/` is ignored because Expo prebuild regenerates it from the app config.

## Android Keystore self-check (debug builds only)

The local `GentleKeystore` Expo module requires Android 12 (API 31) so it can distinguish TEE and StrongBox using `KeyInfo.securityLevel` instead of guessing from the legacy hardware flag. The `connection` key does not require user authentication or an unlocked device. The `approval` key requires strong biometrics or device credentials on each use. With credential fallback, the approval key is bound to the secure user ID; enrolling biometrics alone does not invalidate it, but removing or forcibly resetting the secure lock does.

Rebuild the dev client after changing the module or its Expo plugin. Look for `GentleKeystore self-check` in the `ReactNativeJS` log. On a software-backed emulator expect `connection: ERR_SOFTWARE_ONLY` and, with no lock configured, `approval: ERR_NO_SECURE_LOCK`. After setting a test PIN and relaunching, expect `approval: ERR_SOFTWARE_ONLY`. On hardware, `PASS (tee)` or `PASS (strongbox)` means generation, duplicate refusal, public-key/level readback, policy checks, and deletion passed. `FAIL(policy)` reports a policy mismatch. Android versions before API 36.1 (including the Galaxy A22) cannot read the unlocked-device requirement from `KeyInfo`; the other policy checks still run. The check uses debuggable-only `debugSelfCheckGenerate(profile)` and `debugSelfCheckDelete(profile)` to manage fixed, profile-derived `gentle-selfcheck-` aliases. Generation uses the ordinary hardware-only policy; neither entry point accepts an alias. On hardware, a successful debug lifecycle is followed by an ordinary generate/read/delete round trip on a fresh non-reserved alias. The alias is recorded in AsyncStorage before generation and cleared only after verified deletion; an interrupted run retries that cleanup at the next start. A round-trip or recovery failure reports `FAIL(ordinary)`. No aliases or private keys are logged.

After `connection: ERR_SOFTWARE_ONLY`, a debuggable client runs a separate, temporary policy probe. Expect `connection-policy: PASS(policy-probe)` and readback of `readable=false unlockedDeviceRequired=null` on API 34 and 36.0, or `readable=true unlockedDeviceRequired=false` on API 36.1. The probe deletes its key and does not relax the hardware requirement for normal generation. Ordinary generation and deletion return `ERR_ALIAS_RESERVED` for both `gentle-selfcheck-` and `gentle-policy-probe-` aliases, even when absent. Reads remain available to verify cleanup. The self-check reports `FAIL(reserved)` if ordinary generation or deletion for either reserved namespace does not return `ERR_ALIAS_RESERVED`. The probe and self-check entry points return `ERR_UNSUPPORTED` in non-debuggable apps.

To check the readback against the OS version reported by the image itself (`ro.build.version.sdk_full`) rather than by the module, run `bash scripts/verify-keystore-policy.sh <avd>...` after `assembleDebug`, for example with API 34, 36.0 and 36.1 AVDs. Each AVD runs on its own serial (`emulator-5580`), whose AVD name is checked before install, so an attached phone or another emulator is never touched. The script stops the app after approval readiness and requires exactly four ordered messages from that launch: connection refusal, probe readback with the image's API, probe PASS, and approval refusal (no lock screen). It exits non-zero on mismatches, crashes, unreadable version properties, or API 36 without `sdk_full`, which cannot distinguish 36.0 from 36.1. If `adb devices` fails, the verifier aborts without launching an emulator. Run `pnpm test` with Node 24.22 for offline pending-alias, connection-proof vectors and verifier fixtures.

To verify the five native debug entry points refuse in a non-debuggable app, run `pnpm verify:release-refusal` after preparing the generated Android project. This builds the debug dev-client variant with the app's debuggable flag off and runs it via Metro on the `gentle-mobile-api34` AVD (or pass another API 34 AVD name). Expected: exactly one self-check message, `GentleKeystore self-check non-debuggable: ERR_UNSUPPORTED x5`.

After the ordinary connection lifecycle passes, the debug self-check generates an attested connection key with a fixed challenge. It compares the attestation leaf SPKI natively, signs and locally verifies a fixed transcript hash, and deletes the key. Failure reports `connection: FAIL(proof)`. Success emits one extra line, `GentleKeystore self-check connection-proof: spki=<hex> transcript=<hex> sig=<hex>`, containing only public values. From the repository root, substitute those values into:

```sh
cargo run -q -p gentle-remote-e2ee --example verify_device_proof_p256 -- --spki SPKI_HEX --transcript TRANSCRIPT_HASH_HEX --sig SIGNATURE_HEX
```

The ordinary `generateConnection(alias, challengeHex)` accepts a 16–128 byte hex challenge and returns the public SPKI, hardware level and leaf-first attestation chain. `connectionProof(alias, transcriptHash)` signs without a prompt and returns canonical low-S DER as hex. These offline phone checks do not exercise the live host challenge, attestation submission and host admission at pairing (T6), or a real locked relay reconnect (T14).

For the optional locked-sign probe, start Metro with `EXPO_PUBLIC_GENTLE_LOCKED_PROBE=1 pnpm start --localhost`. With a secure lock configured, open the debug client unlocked, wait for the normal Keystore lines, then lock the phone within 90 seconds. Keep it locked and read `adb logcat -d -s GentleKeystoreLocked` over USB. Expect `locked-sign: locked=true spki=<hex> transcript=<hex> sig=<raw DER hex>` or `locked-sign: ERROR <code>` (`ERR_LOCK_TIMEOUT` if no lock was observed in time). The probe deletes its test key before reporting success. That native line contains raw JCA DER and is early evidence only. Read `adb logcat -d -s ReactNativeJS` for `GentleKeystore self-check locked-proof: locked=true spki=<hex> transcript=<hex> sig=<low-S DER hex> verified=true`. Feed the values from this normalized `locked-proof` line to the Rust verifier above.

## Debug host pairing (attestation and activation)

1. Rebuild the Android dev client using the commands above; `generateApproval(alias, challengeHex)` is a new native entry point. It applies the ordinary hardware-only, per-use authentication policy and returns DER SPKI and the leaf-first attestation chain as standard Base64. Configure a secure screen lock on the A22.
2. Start `pnpm start --localhost` here. For the selected device, run `adb -s <serial> install -r android/app/build/outputs/apk/debug/app-debug.apk` and `adb -s <serial> reverse tcp:8081 tcp:8081`, then open the local Metro project.
3. Start a fresh [`gentle-remote pair`](../../crates/host/README.md) (it requires `--signer-file`; see [`docs/runbooks/pair.md`](../../docs/runbooks/pair.md)) against the deployed relay, using this build's package and signing certificate digest. In **Debug: host pairing**, enter a device label, paste the code below the terminal QR (or an `orca://pair` URL), and tap **Connect**.
4. Expect `connecting` then `admitted` within 20 seconds. On a software-backed emulator, expect `ERR_SOFTWARE_ONLY` at connection-key generation, with no `connection_bound`. On the A22, expect `connection_bound` then `pending (fingerprint …)`. The app then shows `awaiting host confirmation` and sends nothing while it waits (up to 5 minutes from `pending`; the offer's expiry no longer applies once the invite is spent). On the host terminal, compare the approval-key fingerprint with the one the app shows, type `yes`, then enter the signing passphrase. The host commits the registry and the app shows `activated (head N, digest XXXXXXXX)`, matching the `Committed registry head:` line on the host. The keys are kept and recorded in a small paired marker (aliases and head, no secrets). The app deletes its new keys only on a failure before `pending` or on an explicit refusal frame. After `pending` the host may commit at any moment, so a close without a frame, a timeout, a transport error or a malformed frame are ambiguous: the app keeps both keys, records them as `unconfirmed` and shows `Not confirmed — check the host; if it shows `Committed registry head`, the phone is paired. Otherwise re-pair.` Check the host terminal. A later slice (A3) reconciles unconfirmed keys with `host.info` and `include_head`. Records are a versioned list, never overwritten, and launch recovery never deletes an alias that appears in one. An unreadable or unknown-version marker is copied to `gentle-pairing-paired.quarantine` (appended) before being reset, and every key alias named in it is kept as an `unconfirmed` record. Pairing grants no workspace access, and the phone does not yet pin the head or verify the registry (slice A3, `host.info` with `include_head`).
5. For another attempt, run `adb -s <serial> shell am force-stop dev.gentleremote.mobile`, reopen the app to clear pending keys, and start the host with a fresh offer. Stop the host with Ctrl+C on unexpected results or if the app has not reached a terminal status within five minutes. Clear the clipboard and record only redacted results, never the code, QR or wire data.

`pnpm test` exercises registration over real Orca v2 framing with a fake relay/host and mocked Keystore, including refusal and restart cleanup. It does not establish Android WebSocket interoperability or verify real attestation chains.

## Orca source and attribution

Metro and TypeScript both read the [in-tree Orca snapshot](../../vendor/orca/8e2fc8760f659832fbe5e1d948526348839034f4/) at `8e2fc8760f659832fbe5e1d948526348839034f4`. The build commands above work without an upstream checkout; `GENTLE_REMOTE_ORCA_DIR` is no longer used. Dependencies resolve from this app’s lockfile, and TypeScript uses the vendored alias and explicit dependency types through its in-memory project config. The checked roots are listed in the app-local lazy entry `src/self-check-modules.ts`. The lazy self-check does not connect to a relay or activate Orca’s optional native gzip codec.

Orca's reused files are **MIT**, copyright © 2026 Lovecast Inc. (Orca's root `LICENSE` at the pin). Preserve that notice with redistributed builds. Expo **58.0.22**, React Native **0.88.1** and react-native-libsodium **1.7.0** match Orca's mobile lockfile versions. Orca's dependency patches are not applied here; its libsodium patch targets iOS only, and the React Native patch set (including WebSocket changes) must be evaluated before claiming transport behavior parity.

Include the snapshot’s [MIT licence](../../vendor/orca/8e2fc8760f659832fbe5e1d948526348839034f4/LICENSE) and [third-party notices](../../THIRD_PARTY_NOTICES.md) with redistributed builds.

Direct dependency licenses (package manifests):

- MIT: `@noble/curves`, `@noble/hashes`, `@react-native-async-storage/async-storage`, `expo`, `expo-crypto`, `expo-dev-client`, `expo-modules-core`, `expo-secure-store`, `fflate`, `i18next`, `react`, `react-native`, `react-native-libsodium`, `zod`, `@types/node`, `@types/react`, `@types/ws`, `@xterm/xterm`.
- Unlicense: `tweetnacl`.
- BSD-3-Clause: `smol-toml`.
- Apache-2.0: `typescript`.
