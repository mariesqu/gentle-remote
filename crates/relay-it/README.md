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

## Not covered (open S9 exit items)

- **TLS against the real public origin.** Everything here is plain `http://127.0.0.1` through the `allow_insecure_loopback` test option of the host client; the production path is `https://` only. The TLS run against the public relay origin needs the deployed relay and stays an open exit item.
- **docker-compose.** The compose form of the relay + issuer deployment is deferred (no Docker here); the same assertions can be pointed at it by changing the harness's relay start.
- **Golden fixtures** for frames are covered by `crates/relay` unit tests (`proof.rs` vectors), not here.
- Timing-dependent behaviour (heartbeat, refresh, rotation) uses real relay timers (15 s pings, 30 s JWKS refetch cooldown) and therefore takes tens of seconds.
