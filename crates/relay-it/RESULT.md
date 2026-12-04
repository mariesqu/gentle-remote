# Relay integration run (T5)

Re-run 2026-12-04 (local time, shortly after midnight; the clock moved past 2026-12-03 during the unit) with `RELAY_IT_REQUIRE=1 cargo test -p gentle-remote-relay-it -- --ignored`, after the second review follow-ups (`Relay::start` retries only a lost port race through `retry_start`, early wrapper exit kills the process group, dial errors are `RelayError::Dial`): **9 passed, 0 failed, 86.9 s**, no relay/node process left behind (`pgrep`). The first run (2026-12-03) and the table below are from the earlier code (same tests, same observations).

Run 2026-12-03 on macOS arm64, Node v24.22.3, pnpm 12.23.0, `cargo test -p gentle-remote-relay-it -- --ignored`. Relay: the pinned Orca `8e2fc87` relay, unmodified, started by `spikes/01-relay-identity/run-relay.sh` (combined role, SQLite in a temp dir). Issuer: `crates/issuer` (file-backed ES256 keys, JWKS on a loopback port). Host: `crates/relay` `run_host` / `connect`, with the `allow_insecure_loopback` test option (plain http/ws on 127.0.0.1).

Result: **9 passed, 0 failed, 85.7 s** (tests run in parallel, one relay each). No relay or node process was left running afterwards.

| Test | Result | Observed |
|---|---|---|
| `register_and_active_with_our_issuer` | pass | assign → hello → proof → ack with our ES256 token; first token's `kid` is the issuer's active key; `/ready` 200 |
| `heartbeat_pings_keep_the_session_alive` | pass | 36 s alive with a 20 s silence timer: the relay's pings arrive and are answered |
| `auth_refresh_keeps_a_short_lived_token_session_past_its_expiry` | pass | 10 s tokens, 85 s alive (past exp + 60 s grace), ≥ 10 tokens minted |
| `relay_restart_refuses_the_rebind_and_the_host_falls_back_to_a_fresh_hello` | pass | SIGKILL + restart on the same port and data dir: host reconnects, rebind refused, plain hello, `rebound = false` |
| `a_network_drop_is_survived_by_reconnecting` | pass | TCP proxy severs everything, relay keeps running: host reconnects with `rebound = true`; generation stayed 1 → 1 (the relay keeps the generation on a successful rebind, so the test asserts `>=`) |
| `a_token_with_only_the_purpose_claim_wrong_is_refused` | pass | same key/claims/host, only `purpose` wrong: `/v1/assign` 401 and control upgrade 401; the correct token connects |
| `an_oversize_frame_on_the_data_path_closes_the_splice_with_4408` | pass | 8 MiB phone→host frame passes; 8 MiB + 1: sender leg closed 1009 (relay frame limit), peer (host data) leg closed **4408** |
| `issuer_key_rotation_needs_no_host_re_pairing` | pass | key rotated with a 40 s activation delay; the relay refetched the JWKS on the unknown `kid` (30 s cooldown), accepted the refresh signed by the new key on the live session, and a new session with the same host identity dialled with the new key |
| `clean_shutdown_closes_the_control_socket_and_returns_ok` | pass | `Disconnected(Cancelled)` then `Ok(())` in < 5 s; relay log: `control closed ... code=1000 reason="host shutdown"` |

Findings recorded while writing these (not defects):
- The oversize case is observed at the peer: the *sender* is closed by the ws library's own 1009 because the relay's `maxPayload` is 8 MiB; the *other* leg receives the relay's 4408 (`peer connection dropped`). This matches spike 6's table ("receiver closed 4408").
- The relay's JWKS cache refetches on an unknown `kid` at most every 30 s, so a new key must not sign sooner than that after publication (the issuer's default activation delay of 900 s is far above it).
- A successful rebind on the same relay process keeps the control generation.

## Not run

- TLS against a public origin, and the docker-compose form of relay + issuer (see README): open S9 exit items.
- The preflight skip path: without `RELAY_IT_ALLOW_SKIP=1` a missing prerequisite now **fails** the test (default); with `RELAY_IT_ALLOW_SKIP=1` (or `true`) it prints `SKIPPED relay integration test ...` and returns; `RELAY_IT_REQUIRE=1`/`true` is strict and wins. Only the exact values `1` and `true` count. Covered by the hermetic test `a_skipped_prerequisite_fails_unless_skipping_is_explicitly_allowed`.
