# Pair an Android phone

## Provision once

- On the host (Linux or macOS), run `gentle-remote init` once, in a directory you own that is not group- or world-writable (for example `mkdir -m 700 ~/.config/gentle-remote`). It creates the host identity, a separate passphrase-encrypted registry signing key, the signed GRRG v2 device registry (empty, counter 1) and, with the optional `--mint-key-file`, the relay-pass credential (see [mint-key](mint-key.md); without the flag `init` prints a hint to create it later). Every target must be a new path: `init` refuses to overwrite any existing file. If it fails, or you press Ctrl-C (or it receives SIGTERM or SIGHUP), it finishes its current step, stops, removes only the files it created and prints what it removed and any file it could not remove (delete those by hand before retrying); it then exits non-zero. The `<registry>.lock` file next to the registry is permanent by design: `init` never removes it, and it is safe to leave and never blocks a retry. Type the new passphrase (at least the minimum length) twice at the hidden prompt; it is never printed. `pair` does not create or repair any of these files.

  ```sh
  gentle-remote init --identity-file '<host-identity-file>' --signer-file '<registry-signer-file>' --registry-file '<approved-device-registry>' [--mint-key-file '<mint-credential-file>']
  ```

  It prints `Relay host ID: <id>` and `Registry head: 1 <digest-prefix>`, then the relay-pass credential's public key and the `gentle-remote-issuer enrol` line to run on the relay server. The relay host ID is derived from the host identity; copy it for `--host-id` below. Back up the signer and registry files (losing either means re-pairing every phone) and the identity file.
- Record the canonical HTTPS relay origin (no path or trailing slash), the Android application package, and the SHA-256 digest of the app's signing certificate (64 hex digits, not the APK digest).
- On the VPS, use the deployed issuer to mint a fresh routing JWT scoped to the host's relay ID. For an installation using a key file:

  ```sh
  umask 077
  gentle-remote-issuer --key-file '<issuer-key-file>' mint --sub '<subject>' --prof '<profile>' --host-id '<relay-host-id>' > '<private-token-file>'
  ```

  Use a new private file, transfer it securely to the host, and verify mode `0600`. Do not print, share, or commit it. The token grants relay routing, not phone trust. Use a fresh token if it expires.

Corporate proxies: relay TLS trusts the operating system certificate store (EPIC-4 L24), so a TLS-inspecting proxy such as Zscaler whose root is installed in the OS does not break `pair`. Such a proxy can read and replay the short-lived routing credentials while they are valid, but session content stays E2EE v2 and phone trust stays hardware-attested (see SECURITY.md).

## Pair from the host's local terminal

Do not run `serve` while you pair: `pair` and `serve` share one relay host control connection, so the second kicks the first (`relay control connection closed`). Stop `serve`, pair, let `pair` exit, then start `serve` again.

The hidden passphrase prompt supports only Linux and macOS. Other hosts are refused before the QR is shown with `pairing prompts are not supported on this platform yet`.

An attestation refusal names the failed rule after `attestation key policy rejected: `. `device boot is not verified and locked` means the phone's bootloader is unlocked, so relock it; there is no override.

```sh
gentle-remote pair \
  --identity-file '<host-identity-file>' \
  --signer-file '<registry-signer-file>' \
  --registry-file '<approved-device-registry>' \
  --relay-origin 'https://relay.example.com' \
  --relay-token-file '<private-token-file>' \
  --app-package '<android-package>' \
  --app-cert-sha256 '<64-hex-signing-certificate-digest>'
```

1. The host checks the registry against the signer before showing the QR. Scan the single-use QR (a `gentle-remote://pair?code=` link; the legacy `orca://` form and a raw code are also accepted) with the pairing client and keep the phone connected. The phone must attest both keys.
2. Check the approval-key fingerprint and verified TEE or StrongBox level. The displayed label is sanitized but self-reported, not proof of identity. Type exactly `yes` and Enter only if you intend to trust the key. Otherwise decline or press Ctrl-C.
3. Enter the signing passphrase locally (not echoed). No workspace is allowed by pairing. Success prints `Committed registry head:` with the counter and digest prefix, then `Activation sent.` The encrypted activation result is written to the same connection before it closes, which proves only a local write: delivery is confirmed only when the phone shows its paired state. If the phone does not, verify the registry before retrying (step 4). Before the reply the host also installs a relay reconnect credential for the phone (its token travels only inside the encrypted reply and is never printed). If it cannot be installed, the host prints `activated; reconnect credential not installed (<cause>)` first: the pairing is committed and stays, but the phone cannot reconnect through the relay and says so. Fix the cause, then pair that phone again; remove the extra registry entry with [`revoke`](revoke.md). The causes:
   - `timed out`: the relay did not answer within 10 s. Check the relay and the network, then pair again.
   - `relay refused: <code>` or `relay refused`: the relay answered with an error. `invalid_direct_authorization` and `authorization_expired` mean the control session was not authorized or had lapsed; `rate_limit_exceeded` and `database_transient` are temporary (wait, then pair again); `current_hash_mismatch`, `invalid_relay_basis`, `control_operation_failed` and `unknown_control_message` point at a relay that differs from the pinned build (check its version). Plain `relay refused` carries a code this host does not know; the relay's own log has it.
   - `relay control closed`: the control connection dropped during the install.
   - `no relay device`: this pairing had no relay device or approval-key fingerprint to record (a host bug; please report it).
   - `device record could not be saved`: the file `<registry>.relay-devices` next to the registry is unwritable, damaged or locked by another process for over 3 s; fix its permissions, restore it or retry, then pair again. No credential was installed, so nothing is left at the relay.

   After `timed out` or `relay control closed` the relay may still have stored the credential, so the device record is kept and `serve` will revoke it if you later remove the phone; after an explicit refusal the record is removed. If the host also prints `warning: relay device record written but not durable (directory sync failed)`, the record is written but a crash right now could lose it.
4. If the host says the write may have committed or the reply was not delivered, **do not blindly retry**. Verify the registry chain and look for the expected phone entry and head first. An unchanged, verified registry allows a new attempt with a new offer; an existing entry is not undone by a missing reply. Do not overwrite or reinitialize trust to recover from an ambiguous outcome.

A phone paired before the reconnect transport (it stores the host's dial data at pairing) must be paired again to reconnect through the relay.

After pairing, keep the phone connected with [`gentle-remote serve`](serve.md). To remove a phone, or a duplicate pairing, use [`gentle-remote revoke`](revoke.md).

The host flow is implemented. The first real-device pairing passed on 2026-12-08: a Galaxy A22 5G completed the live challenge and attestation chain, and the phone's activated head and digest prefix matched the host's (Wi-Fi, self-hosted relay; the cellular check is deferred).

## Troubleshooting

- **"relay control connection failed: the relay URL answered with HTTP 403 and an HTML page, which usually means a proxy or firewall blocked it" (or HTTP 407):** a TLS-inspecting proxy may category-block the relay domain with an HTML 403 caution page. A plain "relay control connection failed" has another cause. Accepting it in a browser does not help the command line. Ask for `<relay-origin>` to be categorized or allowlisted, or run the host on an unmanaged machine.
- **`attestation key policy rejected: device boot is not verified and locked`:** the phone's bootloader is unlocked. Relock it (this wipes the phone); there is no override.
- **`ERR_NO_SECURE_LOCK`:** the phone has no screen lock. Set a PIN, password or pattern, then retry.
- **Relay token expired:** the routing token TTL is at most 600 s. Mint it right before `pair`.
- **Phone says "Invalid or expired mobile relay pairing code":** the offer is single-use and expires within 5 minutes; run `pair` again for a new one. When typing the code over adb, send it in chunks of about 100 characters, since one long `input text` can garble it.
