# ADR-0025: Host fetches its own relay passes

Status: Proposed 2026-12-09 (owner sign-off pending). Extends [ADR-0002](0002-reuse-orca-relay.md); [ADR-0012](0012-outbound-only.md) still holds.

## Context

- The issuer is a CLI plus an HTTP server that serves only `GET /jwks.json`, on the private network (`crates/issuer/src/main.rs`, `crates/issuer/src/server.rs`).
- It mints ES256 JWTs with claims `iss`, `aud="orca-relay"`, `sub`, `prof`, `org?`, `relayHostId`, `purpose="host-control"`, `iat` and `exp`. The TTL is at most 600 s. `mint` has no per-caller policy: whoever can run it can mint any tuple.
- The relay binds `relayHostId` to the host's E2EE key itself (`spikes/.upstream/orca/cloud/apps/relay-edge/src/jwt.ts`, `host-relay-handshake.ts`). A refresh requires an unchanged `sub`, `prof`, `org` and `relayHostId`.
- Today the operator runs an SSH mint loop that writes a token file, and `serve` re-reads it (`FileTokens` in `crates/host/src/serve_run.rs`).
- Orca upstream has no minter ([UPSTREAM_AUDIT.md](../UPSTREAM_AUDIT.md)).

Owner decisions, 2026-12-09 (EPIC-4 [L32](../../odd/tasks/epic-4-walking-skeleton.md#l32), T46), quoted verbatim:
- "Mac fetches its own passes from the VPS (Recommended)"
- "One SSH command on the server (Recommended)"
- "A path on the relay address (Recommended)"

## Decision

**Credential and request signing**
- `init` creates a per-host P-256 mint-credential key as an unencrypted `0600` file. `serve` must run unattended and the registry signer is passphrase-protected ([ADR-0017](0017-platform-agnostic-host-signing-key.md)), so the registry signer cannot be used.
- Each request is signed over a domain-separated message: `"gentle-remote/v1/mint"`, method, path, timestamp, nonce and body hash.

**Enrolment**
- `init` prints the credential public key and the `relayHostId`.
- The owner runs `gentle-remote-issuer enrol --pubkey … --sub … --prof … --host-id …` once, over SSH on the server.
- The record binds `{pubkey, sub, prof, org?, relayHostId, status}`.

**Minting**
- The endpoint is `POST /v1/issuer/mint` on the relay hostname, through its own Traefik router. `/jwks.json` stays internal.
- The request carries no identity fields. The issuer mints only for the enrolled tuple, with the TTL fixed server-side at 300 s.

**Abuse controls**
- A ±60 s timestamp window and a nonce cache.
- A per-host token bucket plus a global cap, and a body size cap.
- 429 when a limit is hit.
- A 401 with a static reason for any authentication failure: unknown key, bad signature, revoked, stale, replayed.

**Deployment**
- `ISSUER_MINT_ENABLED` defaults off, so existing deployments are unchanged.
- The issuer joins the proxy network only when it is enabled.

**Revocation and rotation**
- `gentle-remote-issuer revoke` takes effect immediately for new mints. Tokens already issued live at most 600 s.
- Rotation enrols a second key, then revokes the first.

**Host**
- An `HttpTokens` provider implements the existing `TokenProvider` trait (`crates/relay/src/identity.rs`). `FileTokens` stays as a fallback.
- Missing or invalid credential config fails at boot.

**Slices**
- T46a, issuer side: enrolment store, endpoint, limits, CLI and deploy.
- T46b, host side: the `init` credential and `HttpTokens`.

## Consequences

- The issuer becomes internet-facing: a signing oracle limited to enrolled tuples. See [THREAT_MODEL.md](../THREAT_MODEL.md).
- A stolen credential gives routing for one host only, until revoked. It gives no E2EE trust: the host identity stays pinned independently.
- ADR-0012 still holds: the Mac only dials out.
- No relay change and no upstream divergence.
- The unencrypted credential file is readable by same-user malware, like the host identity key ([ADR-0019](0019-host-identity-key-storage-and-rotation.md)).

## Alternatives rejected

- **A bearer secret:** replayable from proxy logs or TLS inspection.
- **Delegation, where the host signs its own tokens:** needs per-host JWKS keys or a relay change. That breaks ADR-0002 and the 600 s cap.
- **An OS keychain:** not platform-agnostic, against ADR-0017.
- **A separate issuer hostname:** the owner chose a path on the relay address.

Changes require owner review and a superseding ADR.
