# Spike 1 + Spike 6 — relay identity and payload limits (T1)

Run date 2026-12-02, Node v24.22.3, pnpm 12.23.0, macOS arm64. Pins: Orca `8e2fc87` (`spikes/.upstream/orca`, untouched), Gentle Shell `d351ebc`. Throwaway code; nothing committed or pushed.

## Verdicts

| Spec | Question | Verdict |
|---|---|---|
| S1 | Can a host register against an **unmodified** relay with our own ES256 issuer? | **GO.** ADR-0002 option 1 (unmodified relay + own issuer) holds. No fork needed. |
| S8 / spike 1 | Static-JWKS issuer passes `/ready` and the host handshake? | **GO** (both observed). |
| S8 / spike 1 | Must `relayOrigin` equal the public URL exactly? | **Yes, exact string.** See "relayOrigin" below. |
| S8 / spike 1 | First-time host via `/v1/assign` with dummy admin config? | **GO.** Observed. |
| S8 / spike 1 | Resume and grace kept across restart on SQLite? | **GO for assignments, device credentials, resume tokens and grace.** Control generation, `controlResumeSecret` and in-flight splices are in memory and are lost (expected; host must not send a stale secret). |
| S6 | What bounds application payloads on the spliced data path? | **The 8 MiB ws frame limit (`maxPayload` on the client and host-data sockets).** The 1 MiB limit applies only to the host control socket. 8 MiB passes, 8 MiB + 1 B fails, both directions. |

## Question text (spec)

- S1: "Minimal ES256 issuer (keypair, static JWKS, token-minting CLI) plus the Orca relay in combined mode … Can a host register against an *unmodified* relay with our own issuer? If not, ADR-0002 falls back to a minimal patched relay fork." (The docker-compose part was not used: no Docker; the relay ran from source with `tsx`.)
- S6: "Audit pass 3 found an 8 MiB relay frame limit and a 1 MiB control-socket limit; confirm which bounds application payloads on the data path and size realistic snapshots and history against it."
- S8 spike 1: "does a static-JWKS ES256 issuer pass `/ready` and the host handshake; does `relayOrigin` have to equal the public URL exactly; are resume and grace semantics kept across restarts on SQLite."

## What was built

- `src/issuer.mjs`: `keygen` (ES256, `keys/issuer-private.jwk.json` mode 0600, `keys/issuer-public.jwks.json`), `serve` (static `/jwks.json` on `127.0.0.1:18081`), `mint` (CLI). Claims: `sub`, `prof`, `org?`, `relayHostId`, `purpose:'host-control'`, `exp`, `iss`, `aud:'orca-relay'`, header `alg ES256` + `kid`.
- `setup.sh` / `run-relay.sh`: copy of the pinned `cloud/apps/relay` + `relay-contract` + `postgres-schema` under `work/cloud` (the upstream checkout is untouched; `diff -r -x node_modules -x dist` of `apps/relay` and `packages/relay-contract` against the pin is empty). Run with `ORCA_RELAY_ROLE` default (`combined`), `DATABASE_URL` unset (SQLite file in the data dir), dummy `ORCA_RELAY_ADMIN_AUDIENCE`, `ORCA_RELAY_DEPLOY_SERVICE_ACCOUNT=dummy@example.invalid`, loopback URLs.
- `src/host-client.mjs` (+`flow.mjs`): Node host client using the pinned `@orca-cloud/relay-contract` zod schemas and `buildHostProofTranscript` / `buildHostChallengePlaintext` / `buildHostProofMacInput`; `tweetnacl` for the NaCl box. It applies the same checks as the pinned desktop host (`src/main/runtime/mobile-cloud-relay/control-channel/relay-host-proof.ts`): it rebuilds the transcript from its own expectation and compares bytes, including `relayOrigin` and `resumeRequested`.

Only one library-level adaptation was needed: `pnpm install` exits non-zero (`ERR_PNPM_IGNORED_BUILDS`, esbuild postinstall skipped; upstream's workspace sets `esbuild: false` too) and `postgres-schema` had to be built with `tsc` because the relay imports its `dist`. No relay source was changed.

## Commands run (exact)

```
cd spikes/01-relay-identity
./setup.sh                                   # or the manual steps below
  # manual: copy cloud/apps/relay, packages/{relay-contract,postgres-schema}, tsconfig.base.json to work/cloud;
  #   (cd work/cloud && pnpm install); tsc -p tsconfig.build.json in relay-contract and postgres-schema; pnpm install --ignore-workspace
node src/issuer.mjs keygen
node src/issuer.mjs serve &                  # 127.0.0.1:18081
./run-relay.sh /tmp/spike1-data &            # 127.0.0.1:18080, SQLite in /tmp/spike1-data/orca-relay.sqlite
curl -i 127.0.0.1:18080/ready                # -> 200 {"ok":true}
node src/t1-register.mjs                     # assign -> hello -> challenge/proof -> ack -> ping/pong -> auth-refresh
node src/t2-negatives.mjs                    # token negatives
PORT=18091 ORCA_RELAY_PUBLIC_URL=http://127.0.0.1:18090 ORCA_RELAY_CELL_URL=http://127.0.0.1:18091 ./run-relay.sh /tmp/spike1-data-b &
MISCONFIGURED=1 node src/t3-origin.mjs       # relayOrigin
DEVICE=phone-2 node src/t4-resume.mjs phase1 # invite -> splice -> credential install
  # restart relay (kill, ./run-relay.sh /tmp/spike1-data)
DEVICE=phone-2 node src/t4-resume.mjs phase2 # resume after restart, rotate, grace
  # restart relay again
DEVICE=phone-2 node src/t4-resume.mjs phase3 # new token current + old token grace after 2nd restart
STALE=1 DEVICE=phone-2 node src/t4-resume.mjs phase3   # stale controlResumeSecret after restart
node src/t5-expiry.mjs                       # ~95 s: token expiry vs refresh
node src/t6-payload.mjs                      # spike 6 payload sweep (~2.5 min, paced for the pre-auth limit)
node src/sizing.mjs                          # spike 6 snapshot/transcript sizing
```
All servers were stopped afterwards (`pgrep` clean, ports 18080/18081/18090/18091 not listening). Scratch left outside the worktree: `/tmp/spike1-data`, `/tmp/spike1-data-b`, `/tmp/spike1-*.log|pid` (parent may remove).

## Evidence — spike 1

### Readiness and registration
- `/ready` with the static-JWKS issuer: `HTTP/1.1 200 {"ok":true}`; relay log `orca_relay_readiness_check ready:true jwksLatencyMs:7 sqlLatencyMs:1`. `/ready` probes the JWKS URL (`process-lifecycle/relay-readiness.ts`; wired at `relay-server.ts:211`), so a reachable static JWKS is sufficient.
- `t1-register.mjs` output:
  ```
  POST /v1/assign      {"status":200,"cellUrl":"http://127.0.0.1:18080","assignmentEpoch":1,"lease":"eyJ…"}
  host-hello-ack       {"generation":1,"activeConnIds":[],"pendingConns":[],"leaseExpiresAt":"…"}
  frames so far        ["host-challenge","host-hello-ack"]
  first ping frame     {"type":"ping","t":1796208153222}      (relay pings every 15 s; host answered {"type":"pong","t":…})
  socket open after refresh   yes                              (auth-refresh with later exp, identical identity)
  refresh w/ changed sub closes   {"code":4401,"reason":"refresh identity changed"}
  ```
  Handshake order observed: Bearer token on the upgrade → `host-hello` (≤2 s) → `host-challenge` → `host-challenge-ack` (≤10 s) → `host-hello-ack` → `ping` / `pong`. Sources: verifier `authentication/relay-token-verifier.ts:6-33`; upgrade `relay-server.ts:837-910`; hello/proof `connections/host-session-registry.ts:1536-1700`; ping `…registry.ts:2368`; refresh `…registry.ts:2234-2243`.
- Token negatives (`t2-negatives.mjs`, unmodified relay): valid → assign 200 / upgrade accepted; wrong `aud`, wrong `iss`, expired, signing key not in JWKS (same `kid`), wrong `purpose` → assign 401 and upgrade HTTP 401; token `relayHostId` ≠ sha256(hostPubKey)[:16] → close `4401 host key binding mismatch`.
- Expiry (`t5-expiry.mjs`, evidence/t5-output.txt): token with 10 s ttl, never refreshed: `invite-create` at ~20 s → `control-error authorization_expired` (session drain-only); closed `4401 "relay authorization expired"` at 75 s (= exp + 60 s grace, detected at the next 15 s heartbeat; `…registry.ts:2357`). Same token refreshed at 4 s with a 300 s token: `invite-create` OK at 20 s and still open at ~90 s.

### relayOrigin (exact string; where the value comes from)
- The relay puts `config.publicUrl` (`ORCA_RELAY_PUBLIC_URL`) into the signed transcript (`…registry.ts:1656`). It never looks at the Host header (`relay-server.ts:671` only uses `publicUrl` as a URL base). `canonicalOrigin` (`config.ts:276-285`) requires an origin with no path or trailing slash, and HTTPS unless loopback.
- The pinned desktop host compares the transcript's `relayOrigin` to `endpoint.origin` it dialled (`relay-control-client.ts:46`, `relay-host-proof.ts` check `relayOrigin`). `/v1/assign` returns `cellUrl` from `ORCA_RELAY_CELL_URL`, which the host dials.
- Observed (`t3-origin.mjs`): relay public=`http://127.0.0.1:18080`:
  - host dials `http://localhost:18080` and expects what it dialled → **host rejects** (transcript mismatch);
  - same dial, host expecting `http://127.0.0.1:18080` → active;
  - relay on :18091 with `PUBLIC_URL=http://127.0.0.1:18090` and `CELL_URL=http://127.0.0.1:18091` → assign returns `cellUrl …:18091`, host dials it, **host rejects**.
- Consequence: `ORCA_RELAY_PUBLIC_URL` and `ORCA_RELAY_CELL_URL` must both be the exact public origin the hosts dial (behind a TLS terminator: the `https://relay.example` origin, not the internal address), and the Rust host must dial exactly the `cellUrl` it gets from assign and use it as expected origin. Aliases (second hostname, IP, trailing slash) break the proof.

### First-time host via /v1/assign with dummy admin config
- Seven required values accepted: `ORCA_RELAY_PUBLIC_URL`, `ORCA_RELAY_CELL_URL`, `ORCA_RELAY_AUTH_ISSUER`, `ORCA_RELAY_JWKS_URL`, `ORCA_RELAY_ASSIGNMENT_SIGNING_KEY` (≥32 chars), `ORCA_RELAY_ADMIN_AUDIENCE` (URL), `ORCA_RELAY_DEPLOY_SERVICE_ACCOUNT` (email) (`config.ts:41-69`). `ORCA_RELAY_ADMIN_JWKS_URL` stays at its default or any URL; the admin routes were never exercised. First `/v1/assign` created epoch 1 and a signed HS256 lease. Not executed: a hello with epoch 1 and no prior assign (source `assignment/assignment-store.ts:3957` and `…registry.ts:1617` say `combined` allows it).
- Rate limits seen: `/v1/assign` per host answers 503 `host-rate-limited` when called twice within seconds (relay log line, `public-assignment-admission.ts:84`); retry after ~10 s worked. Pre-auth admission is 30 attempts per source per minute (`admission-budgets.ts:5`); a splice costs two attempts (phone and host data), so tests had to pace themselves (HTTP 429).

### Resume / grace across restart (SQLite)
Sequence (`t4-resume.mjs`, device `phone-2`; relay killed and restarted on the same data dir twice):
1. phase1: invite → phone `relay-hello {credentialKind:"invite"}` → host `device-credential-install` (basis = that splice) → `installed currentVersion:1`.
2. Restart 1, phase2: `assign(reconnect=true)` 200 epoch 1 → control generation restarts at **1** (was 2; memory floor lost) → phone with the resume token: `relay-hello {credentialKind:"resume", acceptedCredentialVersion:1, acceptedAs:"current"}` → `device-resume-confirmed renewed:true`. Rotation via `authenticated-direct` install (an `invite`-only basis is required for `relay-basis`, `credential-store.ts:891`; a `relay-basis` rotation answered `invalid_relay_basis`) → `currentVersion:2, graceExpiresAt` = +24 h → old token `acceptedAs:"grace"`.
3. Restart 2, phase3: new token `acceptedCredentialVersion:2 acceptedAs:"current"`; old token still `acceptedAs:"grace"`.
4. Stale secret: reconnecting after a restart with the old `controlResumeSecret` makes the relay answer `resumeRequested=false` (it has no session to rebind), so a host that sets `resumeRequested = Boolean(secret)` (as the pinned desktop does) rejects the challenge. A Rust host must drop `controlResumeSecret` and `previousGeneration` semantics on a fresh process or on a refused rebind.
- Persisted in SQLite: assignments (epoch), devices, credential versions, grace. In memory: sessions, control generation floor, `controlResumeSecret`, spliced connections. A relay restart necessarily drops all sockets (not separately observed; the host client was closed before each restart).

## Evidence — spike 6 (payload limits)

Limits in source (pin): `maxFrameBytes = 8 MiB` (`relay-contract/src/protocol-limits.ts:6`), applied as `maxPayload` on the phone and host-data servers (`relay-server.ts:554,560`); control socket `maxPayload: 1024 * 1024` (`relay-server.ts:157`); splice hard queue `8 MiB + 256 KiB` (`admission-budgets.ts:15`), process budget 64 MiB, high/low water 256/64 KiB; splice close triggers `client-oversize-frame` / `host-oversize-frame` (`splice-forwarder.ts`). Content after `relay-hello` is forwarded opaquely, so the bound on application payloads is the per-frame ws limit, not the 1 MiB control limit.

Measured (`t6-payload.mjs`, evidence/t6-output.txt; one binary frame per case, fresh splice per case; receivers had a 64 MiB ceiling so only the relay limits show):

| Payload | phone→host | host→phone |
|---|---|---|
| 512 KiB | pass | pass |
| 1 MiB | pass | pass |
| 1 MiB + 1 B | pass | pass |
| 4 MiB | pass | pass |
| 8 MiB | pass (25 ms) | pass (30 ms) |
| 8 MiB + 1 B | **fail** (splice closed 4408, trigger `client-oversize-frame`) | **fail** (`host-oversize-frame`) |
| 9 MiB | **fail** | **fail** |
| Control socket 1 MiB − 1 KiB / 1 MiB / 1 MiB + 1 B | pass / pass / **closed 1009** | n/a |

So: application payloads over the splice are bounded by 8 MiB per frame; 1 MiB bounds only host-control messages (hello, invite, install, refresh), which our app traffic never uses. An oversize frame kills the whole splice, not just the message (every reconnect would repeat it).

### Sizing against the limits (`sizing.mjs`, evidence/sizing-output.txt)
- Snapshot (`gentle-shell.desktop-feed/v1`): built with the pinned `buildDesktopFeedSnapshot` from synthetic inputs (no real session or transcript read). It contains no message history, and every array is capped (`lib/desktop-feed.ts` `DESKTOP_FEED_LIMITS`).
  - typical (12 todos, 25 changed files, 4 agents, 5 jobs, 60 commands): **19.8 KiB** (commands 14 KiB);
  - every cap saturated with maximum-length strings, profiles excluded: **885 KiB**; profiles upper bound by formula (20×40 roles at cap): ≈ 949 KiB; profiles typical ≈ 7.6 KiB. Theoretical ceiling ≈ 1.8 MiB.
  - Conclusion: a snapshot is always far below 8 MiB (and typically 2 % of 1 MiB); the theoretical ceiling would exceed the 1 MiB control limit, which is irrelevant because snapshots travel on the data path. E2EE framing overhead is not measured here (spike 3); assume ≤ ×4/3 if the ciphertext is base64 in JSON.
- 500-message transcript (assumption table, JSON bytes incl. tool calls/results): 1 KiB/msg → 0.49 MiB; 4 KiB/msg → 1.95 MiB (2.6 MiB at ×4/3); 16 KiB/msg → 7.81 MiB (10.4 MiB at ×4/3, **over 8 MiB**); 64 KiB/msg → 31 MiB (over). Real transcripts were not read (forbidden), so the per-message averages are unmeasured assumptions.
  - Conclusion: an unpaginated 500-message history can exceed one frame in realistic agentic sessions. History must be paginated/chunked (target ≤ 256 KiB-1 MiB per frame, not up to the 8 MiB ceiling); this also keeps splice queue pressure (8.25 MiB hard queue, 64 MiB process budget) and mobile memory low. The upstream comment at `protocol-limits.ts:3-5` says the 8 MiB limit exists only until its own catalog pagination bounds responses, so it may be lowered upstream.

## Go / no-go

1. **S1 GO**: a host registered, was challenged, proved, received frames, answered heartbeats, refreshed auth, created invites, spliced phone connections and installed credentials against the unmodified pinned relay using only our ES256 issuer. ADR-0002 → option 1 (unmodified relay + own issuer), no fork.
2. **S8 questions**: static JWKS passes `/ready` and the handshake (GO); `relayOrigin` must be an exact, canonical, single origin shared by `PUBLIC_URL`, `CELL_URL` and the host's dial target; first-time assign works with dummy admin config; SQLite keeps assignments, device credentials, resume and grace across restarts (control-plane state is memory-only).
3. **S6**: 8 MiB frame is the data-path bound; design for far smaller frames: snapshot as one frame (≤ 0.9 MiB even at caps), history paginated.

## Open follow-ups for the Rust part (T4/T5)

- Rust host must reproduce: `relay-host-proof` checks (all 16 transcript fields, `relayOrigin` byte equality with the dialled `cellUrl`, 10 s window, 30 s clock skew), `crypto_box` open of the challenge, plaintext layout `domain\0 | u32 len | transcript | 32-byte secret`, HMAC-SHA256 over `buildHostProofMacInput`. This client does the same in Node and is a usable oracle for vectors.
- Token refresh loop: mint new token 60–120 s before `exp` (`CONTROL_CONTINUITY_LIMITS`), identical identity claims, later `exp`; handle `4401`.
- Reconnect logic: do not send a stale `controlResumeSecret` after a relay restart; handle assign 503 `host-rate-limited` and 429 pre-auth limits with backoff; generation resets after restart.
- Issuer deployment: static JWKS needs a stable `kid`, an HTTPS URL in production and key rotation plan (the relay uses a stale-if-error JWKS cache, 900 s readiness grace). `iss` must be an exact origin (`ORCA_RELAY_AUTH_ISSUER`). Who mints tokens (per user/profile, `sub`/`prof`/`org`) is an EPIC-1 design item.
- History pagination protocol and per-frame budget (see S6).

## Not verified / limits of this spike

- No Docker/compose; relay ran from source via `tsx` (Node 24, SQLite via `node:sqlite`). No Postgres.
- Loopback HTTP only: no TLS, no proxy/idle-timeout interaction, no real network latency; `ORCA_RELAY_PUBLIC_URL` behind a real TLS terminator was reasoned from source, not run.
- Hello with epoch 1 without a prior `/v1/assign` was not run (source only).
- Rebind with a valid `controlResumeSecret` while the relay stays up was not exercised.
- The 24 h grace expiry and 30-day resume TTL were not waited out; values were read from source and echoed in responses.
- Payload test used one frame per case on loopback; throughput under backpressure, concurrent splices and E2EE framing overhead were not measured. Transcript sizes are assumptions.
- Director-role split, relay edge, multi-cell and admin routes (Google-RS256 verifier) are untested; dummy admin config only means admin routes are unusable.
- The 503 on `/v1/assign` right after an aborted connect was `host-rate-limited` per the log, not a fault.
- Keys are generated under `keys/` (git-ignored); `work/` (ignored) holds a throwaway resume token in `work/state.json`.
