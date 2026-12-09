# Deploy the Gentle Remote relay behind Traefik

| Step | What you will see | What you do | What a pass looks like |
|---|---|---|---|
| 1. DNS | Your DNS console and VPS addresses. | Create an A record for your chosen relay hostname. Add AAAA only if public IPv6 is configured and filtered. | Each record targets the VPS, or your proxy is configured to forward to that VPS. |
| 2. Checkout | An approved revision on the Linux VPS. | Clone or copy the checkout using authorized access. Confirm Docker Compose v2, the existing Traefik network, and HTTP/HTTPS entrypoints. | Traefik owns 80/443; no changes to firewall or other apps. |
| 3. Configure | A private `relay-settings` file outside the source tree. | Copy [`relay-settings.example`](relay-settings.example), set mode 600, and fill in the values. | Unique router prefix; correct canonical hostname; stable assignment key. |
| 4. Deploy | Build and health output. | Run the deploy command below on the VPS. Stop if any check fails. | Public health/readiness, authenticated internal JWKS, and no new wildcard listeners. |
| 5. Verify outside | Trusted TLS and a working WSS connection. | Run the outside checks on a separate network with the verifier. | HTTPS works, WSS host proof succeeds, and no relay/issuer port is reachable directly. |
| 6. Recover | Previous images, or no deployment on a first run. | If a switch started and activation or outside checks fail, run rollback once. | Prior images serve the same origin, or relay services stop; volumes remain. |

For a dedicated host without Traefik, use the [Ubuntu/Caddy deployment](../relay/). Do not run both on one hostname. The Gentle Shell machine still needs outbound access only.

## Prepare and deploy on the VPS

The Docker provider must use the selected shared network and expose entrypoints named `http` and `https`, with the chosen ACME resolver configured. Use a current Compose v2 supporting JSON config and `up --wait`, plus Bash, Git, tar, curl, jq, dig, `ss`, `flock` and GNU coreutils. From the repo root, create a private config directory per deployment:

```bash
umask 077
mkdir -p -m 700 "$HOME/.config/gentle-relay"
settings="$HOME/.config/gentle-relay/relay-settings"
if [ ! -e "$settings" ] && [ ! -L "$settings" ]; then
  install -m 600 deploy/relay-docker/relay-settings.example "$settings"
fi
```

Use one settings file per caller-owned directory (mode `0700`, not a symlink); the deploy lock and release state live alongside it. Edit that file privately. Do not source it or print the resolved Compose config (the assignment key is in the relay's container environment; Docker access is privileged). Avoid shell/Compose overrides of these settings; the script manages `BUILD_TAG` and `ISSUER_BUILD_CONTEXT`. It stages and hashes the Git-visible issuer files before building; do not build the Compose images directly.

| Setting | Value |
|---|---|
| `RELAY_HOST` | Required, e.g. `relay.example.invalid` (replace it). Bare lowercase DNS name; no port, slash or scheme. |
| `TRAEFIK_NETWORK` | Existing external Docker network, default `coolify`. |
| `TRAEFIK_CERTRESOLVER` | Existing ACME resolver, default `letsencrypt`. |
| `ROUTER_PREFIX` | Unique Compose project/router prefix on this Docker host, default `gentle-relay`. |
| `VPS_PUBLIC_IPS` | All expected direct DNS addresses, space-separated, using the same canonical spelling as `dig +short`. In a Compose env file quote lists; do not enter placeholder addresses as real targets. |
| `DNS_PROXIED` | Default `false`. Set `true` only if proxying DNS and after checking the origin IPs in the provider console. |
| `ORCA_RELAY_ASSIGNMENT_SIGNING_KEY` | Required. Generate once with `openssl rand -hex 32` in a private, unrecorded session. Keep this unchanged across releases; it protects assignment leases, not issuer JWTs. |

```bash
bash deploy/relay-docker/deploy.sh --check
bash deploy/relay-docker/deploy.sh --settings "$settings" --check
bash deploy/relay-docker/deploy.sh --settings "$settings" deploy
```

Clone or copy the checkout with a normal umask (e.g. `022`). Since #54, image executability no longer depends on the checkout umask. On a Docker host, `bash deploy/relay-docker/verify-issuer-image.sh` builds the issuer image from a umask 077 copy of the tree and checks, as the image's default user, that its entrypoint and binary are executable (offline tests: `bash deploy/relay-docker/test-deploy.sh`).

Both checks are offline. The first compares the template and Compose variable names; the second also checks the actual settings file's location, ownership, and mode without reading its contents. On the VPS in T4, record the rendered-config preflight and both image builds from the deploy run; do not print the resolved settings.

Use exactly `https://<relay-host>` for the phone and host, both Orca URLs, and the JWT issuer. Orca combined mode stores `orca-relay.sqlite` and its WAL in a named volume. The non-root issuer generates its `0600` file on first start in a separate named volume. Both files survive replacement. Docker publishes no ports; the issuer is on the private bridge only. Traefik only forwards the relay paths allowed by the dedicated-host deployment; do not attach unrelated apps to the private network.

**JWKS stays internal.** Orca verifies ES256 routing JWTs by fetching `http://issuer:18081/jwks.json`. The phone takes relay endpoint/routing credentials through pairing and validates its peer through the E2EE handshake, not the issuer's signing key. No public JWKS is needed, and the mint endpoint is off unless you [enable it](#enable-minting). The deploy check recomputes RFC 7638 thumbprints from the keys seen by the relay, compares them with the active IDs returned by a one-shot issuer container on the key volume, and prints no keys.

**WebSockets and Cloudflare.** Use end-to-end TLS to Traefik (Cloudflare Full (strict), never Flexible), enable WebSockets, bypass cache for this hostname, and confirm the ACME challenge works with your proxy settings. On first activation behind the Cloudflare proxy, expect transient 526 responses until Traefik obtains the origin certificate; the deploy readiness deadline covers this. Orca's host-control protocol sends an application ping every 15 seconds and treats a pong older than 75 seconds as stale. That is not a heartbeat guarantee for idle phone/data sockets. Avoid aggressive proxy idle timeouts; verify idle sessions and reconnect/resync across proxy restarts or network switches. DNS in proxied mode returns edge addresses; the script warns rather than treating them as VPS addresses.

## Enable minting

Optional ([ADR-0025](../../docs/adr/0025-host-fetches-its-own-relay-passes.md)): lets a Gentle Shell host fetch its own relay passes with a signed request instead of an SSH mint loop.

1. Set `ISSUER_MINT_ENABLED=true` in the private settings file and run the same `deploy` command. `deploy.sh` then adds [`compose.mint.yaml`](compose.mint.yaml): the issuer joins the Traefik network and one router sends `POST https://<relay-host>/v1/issuer/mint` (that exact path, on port 18081) to it. `/jwks.json` is never routed. The route carries a per-source-address Traefik rate limit and in-flight cap in front of the issuer's own limits. The setting must be exactly `true` or `false` (quotes, a CR and a trailing `# comment` are ignored; absent means `false`); anything else, such as `True` or `yes`, fails the deploy.
2. Enrol each host once over SSH, following the [issuer mint runbook](../../docs/runbooks/issuer-mint.md). Until a key is enrolled every request is a 401.
3. Set it back to `false` and deploy again to close the route; enrolments stay in the key volume.

The issuer refuses to start if the enrolment file exists but is unreadable or not `0600`; a missing file is an empty one. A `revoke` applies to the next request without a restart.

### Upgrade note

`deploy.sh` now reads `ISSUER_MINT_ENABLED` strictly. A settings file whose `ISSUER_MINT_ENABLED` is anything other than `true` or `false` (for example `True`, `yes`, an empty value, or `true#x` with no space before the `#`) now fails the deploy, including `--check` and `rollback`, before any Docker call. Fix the value (or remove the line) and run again.

## Outside checks and recovery

Use the dedicated-host [outside checks](../relay/README.md#outside-checks-t4-evidence) with these differences: HTTP must redirect to canonical HTTPS (status can differ); HTTPS health and non-degraded readiness must pass; public `/jwks.json` and admin paths must not be routed (expect 404 or Traefik's 503 `no available server`; a 503 alone is not proof that a route is absent). Run the [authenticated WSS verifier](../relay/README.md#authenticated-wss-verifier-check), using this command **instead** of the dedicated-host mint command. Stream its stdout directly into the verifier's private stdin over approved SSH; do not log the token, the separate lease, or frames:

```bash
docker compose --env-file "$HOME/.config/gentle-relay/relay-settings" -f deploy/relay-docker/compose.yaml exec -T issuer gentle-remote-issuer mint --sub '<test-subject>' --prof '<test-profile>' --host-id='<relay-host-id>'
```

Write `--host-id=...` with the `=`: a relay host id can start with `-`, which the argument parser otherwise reads as a flag.

Verify assignment returns the exact origin and hand the verifier both the assignment epoch and the separate lease as described there. Scan the **VPS origin addresses**, not proxy IPs; 18080/18081 must not be externally reachable, and any other reachable port must already be approved for the host. A wildcard listener diff is supplementary, not proof against Docker forwarding. Confirm both IPv4 and IPv6 where configured.

To rotate, use the same Compose `exec -T issuer gentle-remote-issuer` command with `rotate` instead of the mint arguments. Keep the default activation delay and verify internal JWKS; never roll back the key file.

```bash
bash deploy/relay-docker/deploy.sh --settings "$HOME/.config/gentle-relay/relay-settings" rollback
```

Build failures before the switch leave the current release alone; do not roll back those. After a failed or interrupted switch, rollback starts the last verified images without a build/pull or public DNS checks. Verify public ingress separately once DNS is healthy. After a successful switch with failed outside checks it starts the prior images. With no previous images it stops the stack without removing volumes. Keep the deployment environment, private release files, and retained images. Rollback restores the saved Compose definition and image tags without rendering the checkout; if a legacy release has no snapshot, it warns and tries those tags with the current definition. A healthy redeploy of an unchanged tag backfills its missing snapshot. The mode-600 snapshots contain resolved settings and must not be copied into the checkout or shared. Rollback does not revert volumes; establish SQLite compatibility and secure volume backups before advancing the upstream pin. A failed rollback or unexpected listener requires operator investigation, not repeated rollback commands.
