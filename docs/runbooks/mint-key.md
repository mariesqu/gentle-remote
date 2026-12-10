# The relay-pass credential

[ADR-0025](../adr/0025-host-fetches-its-own-relay-passes.md): instead of an SSH loop that writes a token file, the host asks the issuer for its own relay pass with a signed request. The credential is a P-256 key in a private file. The issuer mints a pass only for the identity the owner enrolled for that key, and the request names none.

The host side is the `gentle-remote init` credential, the `mint-key` command and the `HttpTokens` provider (`crates/host/src/mint_client.rs`). Wiring `serve` and `pair` to it (`--mint-key-file`, an alternative to `--relay-token-file`) is the next slice; until then both still take `--relay-token-file`.

## Create it

- A new install: `gentle-remote init ... --mint-key-file '<mint-credential-file>'` creates it with the other trust files. The flag is optional: without it `init` creates the three files it always did and prints a hint to use `mint-key`.
- An install that predates it, or any later time:

  ```sh
  gentle-remote mint-key --mint-key-file '<mint-credential-file>' --identity-file '<host-identity-file>'
  ```

  It refuses to overwrite an existing file, and the directory must be owned by you and not group- or world-writable.

Both print the public key (SEC1, base64url), its key ID, the relay host ID and the line to run on the relay server, over SSH:

```sh
gentle-remote-issuer enrol --pubkey '<public-key>' --sub '<subject>' --prof '<profile>' --host-id='<relay-host-id>'
```

Add `--org '<organization>'` if the identity has one. The subject, profile and organization are the ones the relay knows this Mac by; the host does not know them. The file is 33 bytes (a version byte and the secret) with mode 0600, not passphrase-protected, because `serve` runs unattended; same-user malware can read it, as it can the host identity. A stolen credential gives routing for this one host until it is revoked, and no E2EE trust.

## Rotate it

The host never has no working key:

1. `gentle-remote mint-key --mint-key-file '<file>' --identity-file '<identity>' --rotate` writes a second key to `<file>.new` and prints its enrol line. The current key is untouched. It refuses to run while a `.new` file exists (activate it, or remove it to start over).
2. Run the printed `gentle-remote-issuer enrol` line on the relay server.
3. `gentle-remote mint-key --mint-key-file '<file>' --activate` moves the new key over the current one in one atomic rename, then removes `<file>.new`, and prints the old key's `gentle-remote-issuer revoke --keyid=...` line. It checks the credential's directory like create does. Restart `gentle-remote serve` so it uses the new key.
4. Run that `revoke` line on the relay server. A pass already issued lives at most 300 s (the issuer fixes the lifetime).

If `--activate` stops between the rename and the removal, both files hold the new key. Run it again: it reports `already active`, removes `<file>.new` and prints no `revoke` line, because the key it would name is the active one. If you never saw the old key's ID, `gentle-remote-issuer list` shows it.

## What the provider does

- Signs `POST <relay-origin>/v1/issuer/mint` as in [PROTOCOL.md](../PROTOCOL.md#relay-pass-minting-t46-provisional), over the same TLS stack as the relay client (the OS trust store). It honours `HTTPS_PROXY`; `crates/host/tests/proxy_env.rs` checks that.
- Caches the pass and fetches a new one when less than 150 s is left: the relay refreshes its control session 60 to 120 s before expiry and needs a new token then. With no pass to fall back on, a call makes up to 3 requests: after a 429 it waits for `Retry-After` (at most 30 s, 5 s if absent), after a 5xx or a network failure 1 s then 2 s, and a 401 is never retried.
- If a refresh fails while the pass in hand is still valid, it keeps using that pass and says so once. A 429 with `Retry-After` also holds off the next refresh for that long.
- On a 401 the line is `this Mac is not enrolled on the relay or was revoked (or its clock is more than a minute off); enrol its mint credential with gentle-remote-issuer enrol`. The issuer gives no reason, so check the three: the key was enrolled, it was not revoked, and this Mac's clock is within a minute.
- It never logs the pass, the key or a response body.
