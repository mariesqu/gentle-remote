# ADR-0002: Reuse Orca relay
Status: Proposed; go/no-go at EPIC-0B spike 1.

## Context
The Orca relay (combined, director and cell modes) requires an auth issuer, JWKS URL, signing key, admin audience and deployment account, and verifies ES256 JWTs with claims `sub`, `prof`, `relayHostId`, `exp` and optional org ([audit](../UPSTREAM_AUDIT.md)). Orca's hosted identity cannot be used without authorization. Pairing offers currently target mobile scope, not runtime scope.

## Options
1. Unmodified relay plus our own minimal issuer (ES256 keypair, static JWKS, token-minting tool).
2. Minimal patched relay fork with a configurable trusted issuer.
3. Rewrite a relay (rejected: violates reuse and wire-compatibility goals).

## Decision
Option 1 if EPIC-0B proves a Rust host can register against the unmodified combined-mode relay with our issuer. Otherwise option 2, recorded in a superseding ADR with the exact patch set.

## Consequences
We operate an issuer and its signing key (secure storage, rotation). The issuer authorizes routing only and is never part of E2EE trust. Interop CI pins the relay revision.

Changes require owner review and a superseding ADR.
