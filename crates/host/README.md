# gentle-remote host

`pair` prints an offer and waits for the phone to start E2EE v2 over the outbound
relay. It verifies both Android key attestations and prints
`attested; awaiting local confirmation (slice 3)` before exiting. It does not
prompt for consent, write trust, or grant session access. Use Ctrl+C to cancel.

Provision an existing private Gentle Remote host identity file. Give only its
relay host ID (the first 16 base64url characters of SHA-256 of the public box key)
to an authorized issuer operator. On the relay VPS they mint a routing token:

```sh
docker compose --env-file '<vps-settings-file>' -f deploy/relay-docker/compose.yaml \
  exec -T issuer gentle-remote-issuer mint --sub '<subject>' --prof '<profile>' \
  --host-id '<relay-host-id>' --ttl 600
```

Transfer stdout privately into a caller-owned regular file with mode 0600 or
stricter (use a private directory and set umask 077 before creating a fresh file).
Do not print or record it, copy the issuer key, or expose a mint endpoint.
Use a fresh JWT per attempt; this slice does not renew it. Run on Unix:

```sh
gentle-remote pair --identity-file '<identity-file>' \
  --relay-origin 'https://<relay-host>' --relay-token-file '<private-token-file>' \
  --registry-file '<approved-registry-file>' --app-package dev.gentleremote.mobile \
  --app-cert-sha256 '<64-hex-digit-app-signing-certificate-digest>'
```

The registry must already exist and pass verification; `pair` only reads it.
Configure the deployed Android package and its signing certificate SHA-256 digest.
Repeat `--app-cert-sha256` to allow multiple certificates.

Use the same canonical HTTPS origin as the relay, without a trailing slash.
Scan the QR or enter its text below it. Treat both as credentials: do not pipe
or record this output. The app invite is single-use and valid for at most five
minutes, limited by the relay deadline. Once finished, dispose of the token file
privately. For the ignored integration test, see [relay-it](../relay-it/README.md).

Behind a corporate TLS-inspecting proxy (for example Zscaler), relay TLS trusts the
operating system store, so no extra configuration is needed when the proxy's root is
installed in the OS. Explicit `HTTPS_PROXY` support is not implemented yet.
