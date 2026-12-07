# gentle-remote host

`pair` prints an offer and confirms the outbound relay attachment on the phone's
first data frame (expected E2EE initiator in slice 2), within 30 seconds or before the invite
expires, whichever comes first.
It does not register a device, write trust, or grant access. Use Ctrl+C to cancel.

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
  --relay-origin 'https://<relay-host>' --relay-token-file '<private-token-file>'
```

Use the same canonical HTTPS origin as the relay, without a trailing slash.
Scan the QR or enter its text below it. Treat both as credentials: do not pipe
or record this output. The app invite is single-use and valid for at most five
minutes, limited by the relay deadline. Once finished, dispose of the token file
privately. For the ignored integration test, see [relay-it](../relay-it/README.md).
