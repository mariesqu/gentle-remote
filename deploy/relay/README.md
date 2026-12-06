# Deploy the Gentle Remote relay (Ubuntu 24.04 LTS)

| Step | What you will see | What you do | What a pass looks like |
|---|---|---|---|
| 1. DNS | Your domain's DNS console and the VPS public IPs. | Create an A record for `relay.<domain>`. Add AAAA only if public IPv6 is configured and filtered. Run the DNS checks below. | Every published address is this VPS; there is no stale AAAA or proxy/CDN in front. |
| 2. SSH | The VPS console's SSH host-key fingerprint and a new SSH prompt. | Confirm the fingerprint independently, connect as the sudo-enabled deploy user on TCP 22, and keep the provider console and an existing SSH session available. | A second SSH login works and the OS is Ubuntu 24.04 LTS. |
| 3. Install | Read-only check output, then package/build and service output on the VPS. | Prepare the Linux issuer binary and run the install commands below on the VPS. | Pin/build steps finish and the installer prints `PASS` with the three health endpoints. |
| 4. TLS certificate | Caddy provisioning a publicly trusted certificate; an HTTP-to-HTTPS redirect. | Check the redirect and health commands from a separate network. Stop if certificate validation fails; never bypass TLS verification. | HTTP redirects to the same hostname over HTTPS; the HTTPS request validates the hostname and chain. |
| 5. Public health and WSS | JSON for health, readiness and JWKS; an unauthenticated WebSocket upgrade is rejected. | Run the outside checks below. Have the verifier exercise one authenticated assignment and control handshake against this origin. | Health and non-degraded readiness return 200, JWKS has only public P-256 keys, the no-token upgrade returns 401, and authorized assignment returns the exact origin and the host proof succeeds. |
| 6. Firewall | UFW status, external TCP scan and provider firewall rules. | Use the commands below and repeat the external verification for each published address. | Only TCP 22 (operator network), 80 (ACME/redirect) and 443 (HTTPS/WSS) are allowed; 18080/18081 and admin paths are not public. The Gentle Shell machine needs no inbound listener. |
| 7. Rollback | The preceding release's health result, or disabled services on a first install. | If the switch started and activation or outside checks fail, follow rollback. If the installer stopped before the switch, leave the current release serving and correct the error; do not roll back. | The previous bundle serves the same origin again, or nothing serves the relay on a first installation. |

Already running Traefik or Coolify on ports 80/443? Use the [Docker deployment](../relay-docker/) instead; do not install Caddy alongside it.

Replace placeholders before running commands. Use a dedicated x86-64 or ARM64 Ubuntu 24.04 VPS without other workloads, exposed containers, pre-existing Caddy sites or custom firewall/forwarding rules. Use provider ingress rules to limit TCP 22 to the operator network and permit TCP 80/443 from the internet, for both IP families as applicable; deny all other ingress. Keep the provider console available; stop at any unexpected SSH prompt, DNS result, firewall rule or command failure. Do not run the installer on the Mac.

## DNS and login

On your operator machine:

```bash
dig +short A relay.<domain>
dig +short AAAA relay.<domain>
ssh -p 22 <deploy-user>@relay.<domain>
```

On the VPS:

```bash
lsb_release -ds
command -v ufw && sudo ufw show added
```

An empty rule list (or only the three exact TCP allows below) is expected. If UFW isn't installed yet, the installer installs it. Confirm there are no other ingress rules at the OS or provider layer. If DNS has not propagated, wait for the record's TTL and recheck before starting.

## Build the issuer and install (VPS only)

Place a checkout of the approved Gentle Remote revision on the VPS using your authorized repository access. From its root, use stable Rust (at least 1.90) and Cargo already installed for the deploy user. This builds the Linux binary on the target architecture and libc, avoiding macOS cross-compilation and any transfer of private material.

```bash
sudo apt-get update
sudo apt-get install -y build-essential
cargo build --locked --release -p gentle-remote-issuer
bash deploy/relay/install.sh --check
sudo bash deploy/relay/install.sh '<domain>' target/release/gentle-remote-issuer
```

Use the actual domain in that quoted argument (not the `relay.` prefix). The installer fetches unmodified, MIT-licensed [Orca](https://github.com/stablyai/orca), verifies commit `8e2fc8760f659832fbe5e1d948526348839034f4`, checks Node 24.22.2 against nodejs.org's HTTPS checksum list, and builds the relay plus its two workspace libraries with pnpm 12.18.0 and Orca's frozen cloud lockfile. See [Third-party notices](../../THIRD_PARTY_NOTICES.md). This is Orca's combined mode with SQLite, not an Orca Cloud deployment. Caddy uses automatic public ACME TLS (Let's Encrypt by default, with its configured fallback); port 80 only redirects or handles ACME, never proxies. Orca is fenced to loopback traffic by systemd and by the VPS firewall; the issuer binds loopback. Admin paths are not proxied and no admin JWKS is provided.

UFW is enabled before the third-party build. The build runs in a transient systemd unit with outbound connectivity but no TCP/UDP binds and no surviving build-user processes. Before starting Orca or Caddy, the installer checks that the issuer service owns the loopback listener and compares the served public keys’ RFC 7638 fingerprints with the IDs in the local key file. It never prints key material. Reinstalling identical inputs checks health only: it does not restart services or change rollback history, even if health fails.

Use exactly `https://relay.<domain>` (no port, alias, path or trailing slash) for the host and phone's relay origin, both Orca URLs, and the issuer's `iss` claim. Orca retrieves JWKS directly on loopback; the public copy is `https://relay.<domain>/jwks.json`. Only local operators can mint routing tokens; there is no mint endpoint. Routing authorization does not replace end-to-end encryption or device trust.

Allow the initial build/downloads to finish, then allow up to two minutes for the installer's bounded health checks. If anything fails, stop and inspect locally; do not share raw logs or credentials:

```bash
sudo systemctl status gentle-relay-issuer.service gentle-orca-relay.service caddy.service --no-pager
sudo journalctl -u gentle-relay-issuer.service -u gentle-orca-relay.service -u caddy.service -n 80 --no-pager
sudo ufw status verbose
```

## Outside checks (T4 evidence)

From another network, with curl, jq and Nmap already available:

```bash
curl -qfsSI --max-time 10 http://relay.<domain>/health
curl -qfsS --max-time 10 https://relay.<domain>/health | jq -e '.ok == true'
curl -qfsS --max-time 10 https://relay.<domain>/ready | jq -e '.ok == true and .degraded != true'
curl -qfsS --max-time 10 https://relay.<domain>/jwks.json | jq -e '.keys | length > 0 and all(.[]; .kty == "EC" and .crv == "P-256" and (has("d") | not))'
curl -qsS --http1.1 --max-time 10 -o /dev/null -w '%{http_code}\n' -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' https://relay.<domain>/v1/host/control
curl -qsS --max-time 10 -o /dev/null -w '%{http_code}\n' https://relay.<domain>/v1/admin/disabled
nmap -n -Pn -sT -p- --open --host-timeout 5m <vps-ipv4>
nmap -6 -n -Pn -sT -p- --open --host-timeout 5m <vps-ipv6>
```

Skip the IPv6 scan only if no public IPv6 is configured. For dual stack, repeat the HTTPS checks with `curl -4` and `curl -6` (place the switch after `-q`, which must stay first). Expect 308 with the canonical HTTPS location, three successful JSON checks, 401 for no-token upgrade, and 404 for the admin path. A timed-out scan is inconclusive. TCP 22 should appear only from the approved operator network; verify also from a network outside that allowlist. From the VPS, `sudo ufw status verbose` should show active, default deny incoming and only allows for 22/80/443 TCP on both families. Record only statuses, redacted rule summaries and the authenticated check result; the 401 alone does not prove a successful WSS session.

### Authenticated WSS verifier check

Use the [host-proof helper](../../spikes/01-relay-identity/src/host-client.mjs) from a verifier checkout with its spike dependencies already prepared. Use `loadHostKey` with a fresh path in a private temp directory; give only its derived `relayHostId` to the VPS operator. Do not use the spike's issuer or run its `t1-register.mjs`: that script mints with the wrong key and logs part of the lease.

On the VPS, stream the following command's stdout directly to the verifier's private stdin over approved SSH (no terminal output, shell tracing or recording). Use dedicated test subject/profile values:

`sudo -u gentle-relay-issuer /opt/gentle-relay/current/gentle-remote-issuer --key-file /var/lib/gentle-relay-issuer/key.json mint --sub '<test-subject>' --prof '<test-profile>' --host-id '<relay-host-id>'`

In the verifier, use that token in memory: call `assign(origin, token, hostKey.relayHostId)` and require HTTP 200 with `cellUrl === origin` before dialing. Call `connectControl` with the same `origin`, `token`, `hostKey` and `epoch: response.body.assignmentEpoch` and `lease: response.body.lease` (where `response` is the object returned by `assign`). The lease is a separate credential: keep it in memory and never log it. Pass only if the helper verifies the challenge transcript and receives `host-hello-ack` within 15 seconds; then close the socket. Stop on a mismatch or timeout; record only pass/fail and status, not tokens, leases or frames.

## Rotate and roll back

The issuer creates its own `0600` key under a private directory on the VPS. Do not print, export or copy it; retain it in place across releases. To rotate on the VPS:

```bash
sudo -u gentle-relay-issuer /opt/gentle-relay/current/gentle-remote-issuer --key-file /var/lib/gentle-relay-issuer/key.json rotate
```

Verify the public JWKS again. The new key is published immediately and starts signing after the default 900 seconds. The previous key remains published past the lifetime of its tokens, expiry grace and relay cache. Do not shorten the delay or roll back the key file.

Caddy runs with `admin off` and is restarted for config changes; there is no unauthenticated local API for build code to reach. The build runs before a fresh Caddy package can start. If the installer reports an existing TCP 2019 listener, stop and have the VPS operator disable it before retrying. For a legacy Caddy install, use `sudoedit /etc/caddy/Caddyfile` to add `admin off` to the global options, validate with `sudo caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile`, then run `sudo systemctl restart caddy.service` and recheck health before retrying.

If the installer says **Stopped before switch**, do **not** roll back: check the current release using the outside health checks (skip if this is the first install), fix the error and retry. Use rollback only once a switch has started and activation or outside verification fails. From the deployment checkout:

```bash
sudo bash deploy/relay/install.sh --rollback
```

This restores the previous relay, Node, issuer and service/proxy configuration when available, then reruns health. With no previous release it disables the three services. It keeps the firewall, canonical origin, keys and SQLite files; a live rollback drops current sockets and clients must reconnect. Before a future version that changes SQLite schema or issuer key format, arrange a compatible VPS-local recovery plan; this script does not roll back data. After rollback, repeat the external checks, or confirm HTTP/HTTPS relay service is gone if no previous rollout existed.

Local checks, no network or installation. The regression script sources installer functions without running the CLI and uses only a fresh temp root and service/network stubs:

```bash
bash -n deploy/relay/install.sh
bash -n deploy/relay/test-rollback.sh
bash deploy/relay/install.sh --check
bash deploy/relay/test-rollback.sh
shellcheck deploy/relay/install.sh
```

Run ShellCheck only if already installed. Live TLS, ingress, authenticated routing and rollback evidence belong to T4.
