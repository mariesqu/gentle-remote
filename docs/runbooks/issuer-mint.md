# Issuer mint: enrol, revoke, list, prune

With `ISSUER_MINT_ENABLED=true` (see [Enable minting](../../deploy/relay-docker/README.md#enable-minting)) the issuer answers signed `POST /v1/issuer/mint` requests with a 300 s relay pass. Which identity a pass carries is fixed by the owner at enrolment; the request names none. Protocol: [PROTOCOL.md](../PROTOCOL.md#relay-pass-minting-t46-provisional), decision: [ADR-0025](../adr/0025-host-fetches-its-own-relay-passes.md).

All commands run on the relay VPS, over SSH, inside the issuer container. Replace the placeholders; none has a default.

```sh
issuer() {
  docker compose --env-file "$HOME/.config/gentle-relay/relay-settings" \
    -f deploy/relay-docker/compose.yaml -f deploy/relay-docker/compose.mint.yaml \
    exec -T issuer gentle-remote-issuer "$@"
}
```

## Turning minting on or off

Flipping `ISSUER_MINT_ENABLED` in the settings file and running `deploy` switches to a new release (a rebuild-and-activate, with the same checks as any deploy), even when no source file changed: the switch is part of the release identity. `true` publishes the mint route; `false` removes it. If the switch fails verification, or you change your mind, `rollback` returns to the previous release in its previous mode, because each release's Compose snapshot records the override it ran with.

## Enrol a host (once per host key)

The host creates its P-256 credential key and shows its public key (base64url SEC1 uncompressed point, 65 bytes) and its relay host id (16 characters). Check both with the person at that host, then:

```sh
issuer enrol --pubkey '<host-public-key>' --sub '<subject>' --prof '<profile>' --org '<org>' --host-id='<relay-host-id>'
```

Omit `--org` when the identity has none. It prints `enrolled keyid=<keyid>`; give the keyid to the host. A key can be enrolled once, ever (even after revoke or prune). To rotate a host key, enrol the new key first, then revoke the old one.

## List

```sh
issuer list
```

One line per key: keyid, `active` or `revoked`, sub, prof, org (`-` if none), host id, created (Unix seconds). It never prints a public key.

## Revoke

```sh
issuer revoke --keyid '<keyid>'
```

Idempotent. The next mint request from that key is a 401; no restart. A pass already issued stays valid until it expires (at most 300 s).

## Prune

```sh
issuer prune --older-than-days <days>    # or: issuer prune --all
```

Drops revoked records and keeps their keyids as tombstones, so a pruned key still can't be enrolled again. The enrolment file is capped at 1 MiB; prune when `enrol` reports it is full.

## Troubleshooting

- **A bad enrolment file stops the whole issuer, `/jwks.json` included.** With minting on, the issuer container exits at start (and keeps restarting) when `<key file>.enrol` is unreadable, not mode `0600`, not a regular file or not owned by the issuer user. The relay then cannot fetch the key set either. The log names the file and the mode. Fix it inside the key volume, then let the container restart:
  ```sh
  docker compose --env-file "$HOME/.config/gentle-relay/relay-settings" -f deploy/relay-docker/compose.yaml -f deploy/relay-docker/compose.mint.yaml \
    run --rm --no-deps -T --entrypoint sh issuer -c 'chmod 600 /var/lib/gentle-relay-issuer/key.json.enrol && ls -ln /var/lib/gentle-relay-issuer/'
  ```
  The owner column must be the issuer's own user (the same as `key.json`); if not, recreate the file with `enrol` run through `issuer` as above. As a stopgap, set `ISSUER_MINT_ENABLED=false` and redeploy: the file is not read then, and `/jwks.json` comes back.
- Hosts get 429 with a `Retry-After`: the host bucket (burst 6, one per 10 s) says 10, the issuer-wide bucket (burst 60, one per second) says 1, a full replay cache says 30 (capped well under the 300 s pass lifetime so a host keeps retrying inside its refresh margin), and more than 32 mints in flight at once says 1 and logs `mint busy; refusing`. Traefik also limits each source address on this route.
- **The in-flight cap is shared, by design.** It runs before authentication, so an unauthenticated flood can fill it and make enrolled hosts see 429 until the flood stops. That is preferred over letting the flood pile up in the blocking pool and stall the issuer (and `/jwks.json` with it). Hosts retry and recover. For per-client limits, make Traefik trust the forwarded headers of your proxy (`forwardedHeaders.trustedIPs` on the entrypoint); otherwise its per-address limit sees only the proxy. The issuer log line `mint nonce cache full; refusing` means the replay cache is full (a flood, or a wall clock stepped back); it logs no key ids.
- Hosts get 401: unknown or revoked key, a clock more than 60 s off, a replayed request, or a bad signature. The issuer deliberately does not say which.
