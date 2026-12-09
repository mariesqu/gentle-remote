# gentle-remote-relay-it

Integration tests (T5, S9) of the host relay client (`crates/relay`) against the **unmodified pinned Orca relay**, with our own issuer (`crates/issuer`) minting every token and serving the JWKS on loopback. Test-only crate (`publish = false`, no production code).

The relay is not a container here (Docker is not available, host-foundation L2): it runs natively from source exactly as spike 1 did, via `spikes/01-relay-identity/run-relay.sh`, on that directory's prepared `work/` copy of the pinned `spikes/.upstream/orca` checkout (diff-identical to the pin). The tests only read from `spikes/`; the relay's SQLite data lives in a per-test temp directory that is removed afterwards.

## Run

One-time relay build (needs Node 24 and pnpm; this also writes spike-local, git-ignored files under `spikes/01-relay-identity/`):

```
spikes/01-relay-identity/setup.sh
```

Then:

```
. "$HOME/.cargo/env"
cargo test -p gentle-remote-relay-it -- --ignored            # all, ~90 s (tests run in parallel, one relay each)
cargo test -p gentle-remote-relay-it -- --ignored --nocapture rotation   # one test, with its notes
```

All tests are `#[ignore]` so a plain `cargo test` never starts a relay. Each test starts its own issuer, relay (random port, own data dir) and host identity, and stops everything when it ends (the relay child is killed on drop).

### Preflight

Each test first checks `node` and `pnpm` are on `PATH` and that the relay build exists (`run-relay.sh`, `work/cloud/apps/relay/src/index.ts`, `node_modules/tsx`, the built `relay-contract` and `postgres-schema`, and the pinned `spikes/.upstream/orca` checkout). If something is missing the test **fails** with what is missing and how to fix it (an explicitly requested `--ignored` run must not pass without testing anything). Set `RELAY_IT_ALLOW_SKIP=1` (exact value `1` or `true`) to turn that into a visible `SKIPPED relay integration test ...` that returns; `RELAY_IT_REQUIRE=1`/`true` is strict and wins over it.

### Harness guarantees

- The relay derives its public origin from its port, so it cannot bind port 0. `Relay::start` picks a free port, starts the relay and only succeeds when *that child* logged `listening on <origin>`, is still alive and `/ready` answers; only a lost port race (`is_port_race`: the child exits with EADDRINUSE / "address already in use") is retried, through `retry_start`, with a new port and a fresh data directory; any other start failure fails the test at once. A restart retries on the same port. When the wrapper exits early its whole process group is killed before the child is forgotten.
- The relay runs in its own process group; kill and drop SIGKILL the whole group (not just the `bash` wrapper).
- Every phone-leg/data-leg wait is bounded (`within`), so a stuck relay fails the test instead of hanging it.
- Host retry limits cover the relay readiness window (`READY_WINDOW`, 120 s): reconnects are unbounded and assign retries 60 x up to 5 s.

## What is covered

| Test | S9 item |
|---|---|
| `register_and_active_with_our_issuer` | register and active (assign, hello, proof, ack) against the real relay verifier with our ES256 tokens |
| `heartbeat_pings_keep_the_session_alive` | heartbeat: only the relay's 15 s pings keep a 20 s silence timer from firing over 36 s |
| `auth_refresh_keeps_a_short_lived_token_session_past_its_expiry` | auth refresh: 10 s tokens, session alive 85 s (without refresh the relay closes at exp + 60 s) |
| `relay_restart_refuses_the_rebind_and_the_host_falls_back_to_a_fresh_hello` | reconnect after relay restart, refused rebind falling back to a fresh hello |
| `a_network_drop_is_survived_by_reconnecting` | network drop (a TCP proxy severs every connection, the relay keeps running): the rebind is accepted |
| `a_token_with_only_the_purpose_claim_wrong_is_refused` | isolated wrong-purpose negative (signed by a published key via the issuer `test-helpers` feature; assign 401 and upgrade 401, the correct token passes) |
| `an_oversize_frame_on_the_data_path_closes_the_splice_with_4408` | 8 MiB frame passes; 8 MiB + 1 kills the splice, the peer leg gets 4408 |
| `issuer_key_rotation_needs_no_host_re_pairing` | rotation: a new key is published, signs after the relay's JWKS refetch cooldown, the live session's refresh and a fresh session with the same host identity are accepted |
| `clean_shutdown_closes_the_control_socket_and_returns_ok` | clean shutdown (relay log shows `code=1000 reason="host shutdown"`) |

## External targets (docker-compose and real TLS origin)

The default run above is unchanged. To run the same tests against a deployment instead of the native relay, set `RELAY_IT_TARGET` to exactly `compose` or `remote`. Anything else, or a missing required input, fails every test with a message naming it (hermetic tests cover this). External runs share one relay and one issuer, so they must use `--test-threads=1`.

| Variable | Required | Meaning |
|---|---|---|
| `RELAY_IT_TARGET` | yes | `compose` or `remote` |
| `RELAY_IT_ORIGIN` | yes | relay origin, no trailing slash: `https://...`; compose also accepts `http://127.0.0.1:<port>`. `remote` is dialled over real TLS (the loopback-http test option is off) |
| `RELAY_IT_TOKEN_CMD` | yes | `sh -c` command printing exactly one host-control JWT. Env: `RELAY_IT_HOST_ID` (the `relay_host_id` claim), `RELAY_IT_TTL`, `RELAY_IT_SUB`, `RELAY_IT_PROF`. Called on every token fetch, so it must be quick (10 s limit) and honour the TTL (auth refresh uses 10 s) |
| `RELAY_IT_RESTART_CMD` | no | kills and restarts the relay on the same data, returns once healthy |
| `RELAY_IT_ROTATE_CMD` | no | rotates the issuer key with `RELAY_IT_ACTIVATE_DELAY` seconds; its stdout must contain the CLI line `rotated kid=<kid> ...` |
| `RELAY_IT_ISSUER_KEY_FILE` | no | an issuer key file (mode 0600) the suite may sign with |
| `RELAY_IT_KEY_CMD` | no | prints the issuer's current key file; the suite rewrites `RELAY_IT_ISSUER_KEY_FILE` from it on every use (set it when the key can change during the run) |
| `RELAY_IT_RELAY_LOG_CMD` | no | prints the relay log; the clean-shutdown test looks for the `control closed host=<digest>` line of its own host (digest = first 12 hex of `sha256(relay host id)`, as the relay logs it), not any host's |
| `RELAY_IT_PROXY_BIND` + `RELAY_IT_PROXY_UPSTREAM` | no (together) | a client-side TCP proxy in front of the relay (`host:port` each); the origin must resolve to the bind address |
| `RELAY_IT_SKIP_LOG` | no | file that also receives every `SKIPPED ...` line |

Tokens are never printed; only their `kid`.

### What runs where

A test whose optional input is absent returns early and prints `SKIPPED <test> (RELAY_IT_TARGET=...): <reason>` to stderr (and to `RELAY_IT_SKIP_LOG`); run with `--nocapture` to see it. cargo reports a skipped test as `ok`, so the skip lines are the record that it did not run.

| Test | compose (script) | remote (default inputs) |
|---|---|---|
| `register_and_active_with_our_issuer` | runs | runs (the `kid` is checked against the key file only when one is given; otherwise a kid must be present) |
| `heartbeat_pings_keep_the_session_alive` | runs | runs |
| `auth_refresh_keeps_a_short_lived_token_session_past_its_expiry` | runs | runs (needs the token command to honour a 10 s TTL) |
| `an_oversize_frame_on_the_data_path_closes_the_splice_with_4408` | runs | runs (a frame-size limit in a proxy in front of the relay shows up here as a failure, which is a finding) |
| `clean_shutdown_closes_the_control_socket_and_returns_ok` | runs, incl. the relay-log assertion | runs; the relay-log assertion is **skipped** without `RELAY_IT_RELAY_LOG_CMD` (logged as a partial skip) |
| `relay_restart_refuses_the_rebind_and_the_host_falls_back_to_a_fresh_hello` | runs (`docker compose kill` + `up --wait`) | **skips**: needs control of the relay process; never restart a production relay for a test |
| `issuer_key_rotation_needs_no_host_re_pairing` | runs (`rotate` in the issuer container) | **skips**: would rotate the production issuer key |
| `a_token_with_only_the_purpose_claim_wrong_is_refused` | runs (key file copied out of the issuer container) | **skips** without `RELAY_IT_ISSUER_KEY_FILE`: it must sign with a published key, and the production private key should not leave the host |
| `a_network_drop_is_survived_by_reconnecting` | runs (proxy in front of the published port) | **skips** without a proxy. Optional: map the relay hostname to `127.0.0.1` in `/etc/hosts`, set `RELAY_IT_PROXY_BIND=127.0.0.1:443` (root needed) and `RELAY_IT_PROXY_UPSTREAM=<relay-ip>:443`; TLS stays end to end, the suite kills its own sockets |

### docker-compose

```
bash crates/relay-it/scripts/run-compose.sh          # extra cargo test args go after the script's own
```

It starts the bundle's own `deploy/relay-docker/compose.yaml` (same images and hardening) with the test overlay `compose/override.yaml` and the placeholder settings `compose/relay-settings.test`: loopback only, no Traefik, no TLS, no real hostname (a throwaway Docker network stands in for the Traefik one, a fresh assignment key is generated). The overlay changes only the origin the stack announces (`http://127.0.0.1:<port>`) and publishes the relay on one loopback port; the suite reaches it through its own proxy on the announced port. Restart, rotation, token minting (`gentle-remote-issuer mint` in the issuer container) and logs go through `docker compose`. A trap tears everything down, including the volumes. Needs Docker with the compose v2 **and buildx** plugins (the issuer image uses `COPY --chmod`), openssl, curl and network access for the image builds. Project name `gentle-relay-it`; it refuses to start if that project already has containers.

### Real public origin over TLS (operator procedure)

The operator mints a short-lived token per request with their own access to the issuer (for the Traefik bundle: `docker compose ... exec -T issuer gentle-remote-issuer mint ...` over approved SSH, see `deploy/relay-docker/README.md`), and each test uses a freshly generated throwaway host identity, so no real phone, pairing or existing relay host id is touched. The hosts register under random relay host ids on the real relay.

```
RELAY_IT_TARGET=remote \
RELAY_IT_ORIGIN=https://<relay-host> \
RELAY_IT_TOKEN_CMD='ssh <vps> "docker compose --env-file <settings-path> -f <bundle-path>/compose.yaml exec -T issuer gentle-remote-issuer mint --sub $RELAY_IT_SUB --prof $RELAY_IT_PROF --host-id=$RELAY_IT_HOST_ID --ttl $RELAY_IT_TTL"' \
RELAY_IT_SKIP_LOG="$(mktemp)" \
cargo test --locked -p gentle-remote-relay-it -- --ignored --test-threads=1 --nocapture
```

Expect about 5 minutes. Afterwards read the `SKIPPED` lines (also in `RELAY_IT_SKIP_LOG`); with these inputs exactly the restart, rotation, wrong-purpose and network-drop tests skip, plus the relay-log assertion of clean shutdown.

## Not covered (open S9 exit items)

- **TLS against the real public origin** and **docker-compose**: the tooling above exists; their run results are recorded in `RESULT.md` ("EPIC-2 exit runs").
- **Golden fixtures** for frames are covered by `crates/relay` unit tests (`proof.rs` vectors), not here.
- Timing-dependent behaviour (heartbeat, refresh, rotation) uses real relay timers (15 s pings, 30 s JWKS refetch cooldown) and therefore takes tens of seconds.
