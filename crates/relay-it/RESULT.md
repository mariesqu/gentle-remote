# Relay integration run (T5)

## EPIC-2 exit runs (2026-12-09)

### (a) docker-compose: PASS, 9 passed, 0 failed, 0 skipped (182 s)

`bash crates/relay-it/scripts/run-compose.sh` on macOS arm64, Docker 29.5.2 on colima, Compose 5.8.1, buildx 0.39.1: the bundle's own `deploy/relay-docker/compose.yaml` (unmodified relay image at the pinned Orca commit, our production issuer image) plus the loopback overlay; `--ignored --test-threads=1`. Exit 0, teardown clean (no containers, networks or volumes left). The unmodified relay accepts `http://127.0.0.1:<port>` as its public origin and issuer under `NODE_ENV=production`.

All ok, none skipped: `a_network_drop_is_survived_by_reconnecting` (rebound = true), `a_token_with_only_the_purpose_claim_wrong_is_refused`, `an_oversize_frame_on_the_data_path_closes_the_splice_with_4408` (sender 1009, peer 4408), `auth_refresh_keeps_a_short_lived_token_session_past_its_expiry`, `clean_shutdown_closes_the_control_socket_and_returns_ok` (relay log asserted), `heartbeat_pings_keep_the_session_alive`, `issuer_key_rotation_needs_no_host_re_pairing`, `register_and_active_with_our_issuer`, `relay_restart_refuses_the_rebind_and_the_host_falls_back_to_a_fresh_hello`.

Found and fixed while getting it green:
- The first full run (7 passed, 2 failed): the wrong-purpose test asserted `RelayError::Dial("401")`, but the relay crate now returns `RelayError::HttpAnswer { status: 401, .. }` on the control upgrade (stale in native mode too, since the native `--ignored` suite is not in CI); it now asserts exactly that. The other `Dial`/`AssignStatus` assertions were checked: the assign 401 is still `AssignStatus(401)` (`AssignProxyBlock` is only a 403/407 HTML answer).
- `register_and_active` compared against a key-file copy taken at start, stale after the rotation test (name order runs it first): the suite now re-copies the key file from the issuer container on each use (`RELAY_IT_KEY_CMD`).
- Relay host ids can start with `-`, which `gentle-remote-issuer mint --host-id <id>` reads as a flag (a ~1/64 flake in the oversize test): the script and docs use `--host-id=<id>`; `deploy/relay-docker/README.md` had the same trap in its mint example.

History: the first attempt stopped at the issuer image build because the Mac had no docker buildx (`COPY --chmod` needs BuildKit); the script now checks for buildx first. The run above was made after buildx 0.39.1 was installed.

### (b) TLS against the real public origin: PASS, 5 run, 4 skipped as designed, 0 failed (157 s)

**Re-done 2026-12-09 after review follow-up R3-002** (the clean-shutdown relay-log assertion scoped to this test's own host, `control closed host=<digest>`, and every operator command bounded by a timeout): the same 5 passed and the same 4 skipped as designed, 0 failed (165 s); compose was 9/9 again after the change (183 s). The first remote run, described below, predates the scoping.

Run 2026-12-09 against the owner's self-hosted public origin (https through the deployed Traefik, the Docker relay bundle at the pinned Orca commit, Let's Encrypt certificate verified through the OS trust store), `RELAY_IT_TARGET=remote --ignored --test-threads=1`. Tokens were minted per request on the VPS issuer over SSH (`mint --host-id=<id>`, TTL as the test asks); every test used a freshly generated throwaway host identity, so no paired phone or existing relay host id was touched. The relay log was read for the clean-shutdown assertion.

Ran and passed: `register_and_active_with_our_issuer`, `heartbeat_pings_keep_the_session_alive`, `auth_refresh_keeps_a_short_lived_token_session_past_its_expiry`, `an_oversize_frame_on_the_data_path_closes_the_splice_with_4408` (sender 1009, peer 4408), `clean_shutdown_closes_the_control_socket_and_returns_ok` (relay log asserted).

Skipped as designed (each covered by the compose run above): `relay_restart_refuses_the_rebind_and_the_host_falls_back_to_a_fresh_hello` (no restart of the production relay), `issuer_key_rotation_needs_no_host_re_pairing` (no production key rotation), `a_token_with_only_the_purpose_claim_wrong_is_refused` (the production signing key stays on the host), `a_network_drop_is_survived_by_reconnecting` (would need a root proxy on 443).

### Default native mode: PASS, 9 passed, 0 failed (86 s)

Rerun 2026-12-09 with this work applied (`RELAY_IT_REQUIRE=1 cargo test -p gentle-remote-relay-it -- --ignored`, the relay build linked in temporarily): all 9 passed, including the fixed wrong-purpose assertion. Unchanged otherwise; see the run below and the commands in the README. External-target selection is covered by hermetic tests (`an_external_target_must_be_explicit_and_complete`, `without_a_target_the_native_relay_is_used`, `the_rotated_kid_is_read_from_the_issuer_cli_line`).

---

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

- TLS against a public origin, and the docker-compose form of relay + issuer: both done, see "EPIC-2 exit runs" above.
- The preflight skip path: without `RELAY_IT_ALLOW_SKIP=1` a missing prerequisite now **fails** the test (default); with `RELAY_IT_ALLOW_SKIP=1` (or `true`) it prints `SKIPPED relay integration test ...` and returns; `RELAY_IT_REQUIRE=1`/`true` is strict and wins. Only the exact values `1` and `true` count. Covered by the hermetic test `a_skipped_prerequisite_fails_unless_skipping_is_explicitly_allowed`.
