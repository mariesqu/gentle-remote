# ADR-0002: Reuse Orca relay
Status: Accepted 2026-12-03 (option 1); EPIC-0B spike 1 GO ([evidence](../../spikes/01-relay-identity/RESULT.md)).

## Context
The Orca relay (combined, director and cell modes) requires an auth issuer, JWKS URL, signing key, admin audience and deployment account, and verifies ES256 JWTs with claims `sub`, `prof`, `relayHostId`, `exp` and optional org ([audit](../UPSTREAM_AUDIT.md)). Orca's hosted identity cannot be used without authorization. Pairing offers currently target mobile scope, not runtime scope.

## Options
1. Unmodified relay plus our own minimal issuer (ES256 keypair, static JWKS, token-minting tool).
2. Minimal patched relay fork with a configurable trusted issuer.
3. Rewrite a relay (rejected: violates reuse and wire-compatibility goals).

## Decision
Option 1: unmodified relay plus our own minimal ES256 issuer. EPIC-0B spike 1 registered a host, answered the host-proof challenge, heartbeated, refreshed auth and spliced phone connections against the unmodified pinned relay (Orca `8e2fc87`) with a static-JWKS issuer; spike 2 repeated it from a Rust host. No fork is needed; option 2 is not pursued. Any later need to patch the relay requires a superseding ADR with the exact patch set.

## Spike constraints (binding on EPIC-2)
- `relayOrigin` is an exact string: `ORCA_RELAY_PUBLIC_URL`, `ORCA_RELAY_CELL_URL` and the origin the host dials (the `cellUrl` from `/v1/assign`) are one canonical origin with no path, trailing slash or alias; behind a TLS terminator that is the public `https://` origin. The host compares bytes and never normalizes. A mismatch fails the host proof.
- `controlResumeSecret` and the control generation are memory-only on the relay. The host never persists the secret; after a relay restart or a refused rebind (challenge `resumeRequested=false`) it drops the secret and `previousGeneration` and sends a plain hello.
- `/v1/assign` rate-limits (503 `host-rate-limited`) and pre-auth admission returns 429: the host backs off.

## Consequences
We operate an issuer and its signing key (secure storage, rotation). The issuer authorizes routing only and is never part of E2EE trust. Interop CI pins the relay revision.

Changes require owner review and a superseding ADR.
