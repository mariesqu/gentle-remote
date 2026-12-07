# Samsung owner run (T5 and T20)

| Step | What you will see | What you do | What a pass looks like |
|---|---|---|---|
| 1. Prepare (T5) | Samsung **Settings → About phone → Software information** shows the Android version and Build number. | Confirm Android 13+ (API 33). Tap **Build number** seven times (enter your phone PIN on the phone if asked). Back in **Settings → Developer options**, enable **USB debugging**. Use a phone with an existing screen lock if you want to measure per-use authentication; do not change the lock for the probe. | **USB debugging** is on. |
| 2. Connect (T5) | An **Allow USB debugging?** prompt may appear when the Mac first contacts the phone. | Unlock the phone, plug it into this Mac with a data USB cable and unplug other devices/stop emulators. Run `adb devices` locally to trigger the prompt. Accept only from this Mac; if you have its known RSA fingerprint, compare it. Leave **Always allow** unchecked. Do not share the device list. | One entry says `device`, not `unauthorized`. Stop for an unexpected prompt or an unknown computer. |
| 3. Launch the dev client (T5) | **Gentle Mobile**, the development build, not Expo Go. | Follow the prebuilt APK and Metro commands below with the verifier; open the local project from the dev launcher. | Within 60 seconds of opening the project, the self-check screen says `PASS`, including the native sodium round trip. This does not prove the cellular run. |
| 4. Run the probe (T20) | A separate app named **Gentle Key Probe** opens; the terminal shows one JSON result after launch. No biometric or PIN prompt is expected during the probe. | From the repository root, run `bash spikes/06-samsung-keys/run.sh`. The runner requires exactly one authorized device over USB, not wireless debugging. Keep the phone connected until the command finishes. If an app with the probe’s package name is already installed for this user, stop and tell the verifier. Do not remove it unless you know it is a leftover **Gentle Key Probe**. If a prompt is unexpected, stop with Ctrl+C and do not accept it. | Within 60 seconds of launch, one JSON line appears and the script saves it and uninstalls the probe. Software levels and `false` are valid findings, not a harness failure. |
| 5. Send the result and disconnect | The printed `Redacted JSON saved to …` path, or a stop/error message. | Send back **only** the saved JSON or the failing step and its non-identifying error. Stop Metro with Ctrl+C if started. Unplug the cable and turn **USB debugging** off in **Settings → Developer options**. Use **Revoke USB debugging authorizations** only if you want to reset trust for every computer. If the script reports uninstall failure, remove **Gentle Key Probe** from **Settings → Apps**. | No serials, keys, raw logs or certificate bytes shared. USB debugging is off and the probe is gone. |

## T5 commands (use the prepared T1 build)

Confirm that `apps/gentle-mobile/android/app/build/outputs/apk/debug/app-debug.apk` is the T1 build and the app's locked dependencies are already present before asking the owner to start. Stop if the APK is missing; prepare it using the [Gentle Mobile build instructions](../../apps/gentle-mobile/README.md#build-from-this-directory) before rescheduling.

Behind a TLS-intercepting proxy such as Zscaler, JDK-based Gradle builds can fail with PKIX errors.

From the repository root, install the APK only for the foreground Android user and forward the dev server over USB. Stop if the user cannot be determined or either command fails.

```bash
if android_user=$(adb -d shell am get-current-user) && [[ "$android_user" =~ ^[0-9]+$ ]]; then
    adb -d install -r --user "$android_user" apps/gentle-mobile/android/app/build/outputs/apk/debug/app-debug.apk &&
        adb -d reverse tcp:8081 tcp:8081
else
    echo 'Could not determine the active Android user. Stop here.' >&2
fi
```

In a dedicated terminal, run `cd apps/gentle-mobile && pnpm start --localhost`. In the dev launcher, open the local project; if needed press `a` in the Metro terminal to open the Android client. Stop the named Metro process with Ctrl+C on `FAIL`, timeout, or when the self-check is recorded. T20 does not need Metro or the dev client.

If installation was not confirmed, the runner does not uninstall anything. Check Settings > Apps for "Gentle Key Probe" and remove it only if you recognise it as this run’s.

## What the probe measures

This is a standalone framework-only Java Activity using the same plain SDK tools as [spike 5](../05-android/RESULT.md#build-approach-q1-prerequisite). No Gradle, Expo, network permission, new SDK packages or production code are needed. Use Android 13+ (API 33), JDK 17, platform 35, build-tools 35.0.0, `adb` and `jq`. The scripts use the T1 Mac SDK/JDK paths unless `ANDROID_HOME`/`JAVA_HOME` override them. Build outputs, the local diagnostic log `build/build.log`, and evidence are ignored by Git. Do not share raw build logs.

Each check reports `supported` (signing or encryption round trip worked), `unsupported` (the provider rejected the algorithm or parameters), or `failed` (indeterminate). No provider error messages are included.

- **Ed25519:** `generated`, `nonExportable` (no encoded private key returned through the API), `signs` (produced a signature on a fixed byte) and `level` via `KeyInfo`. The default backend is measured as reported, not inferred from non-exportability.
- **AES-256-GCM:** encrypted and decrypted a disposable 32-byte seed-sized fixture using an Android Keystore key, StrongBox first if advertised, otherwise the default backend. `roundTrip` and actual `level` are reported. This does not make a decrypted Ed25519 seed hardware non-exportable.
- **P-256:** requests StrongBox if advertised and falls back to the default backend only if StrongBox key generation fails. `perUseAuth` checks generation of a separate zero-timeout key at the reported level and denial without authentication. No post-authentication signature is attempted; a missing screen lock can make this check false. A separate challenged P-256 key measures attestation, returning only chain count and, if present, a self-issued root subject; no chain trust is implied.
- Hardware Keystore feature version is Android's raw feature number (e.g. `300` for KeyMint 3.0, `0` if absent); the feature number alone does not establish an individual key's security level. `unknown` is not a hardware claim.

Use `bash spikes/06-samsung-keys/run.sh --allow-emulator` for emulator verification only. An emulator run only proves the harness runs. The Samsung result is required for Q5; changing the existing Ed25519 proof or choosing wrapping is out of scope for this probe.
