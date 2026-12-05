# ADR-0016: EPIC-3 registry and attestation decisions
Status: Accepted 2026-12-04 (owner decision; answers Q1, Q2, Q4 and Q5 of [odd/tasks/epic-3-e2ee-pairing.md](../../odd/tasks/epic-3-e2ee-pairing.md), L5). Q3 (anchor acquisition) is the amendment in [ADR-0010](0010-authorization.md#anchor-acquisition-by-the-extension).

## Context
[PROTOCOL.md](../PROTOCOL.md#registry-head-and-phone-pin) names a canonical head record whose SHA-256 is the head digest, and [ADR-0010](0010-authorization.md) fixes the record fields, but not the bytes. The phone pin library (EPIC-3), the host registry (EPIC-3) and the phone (EPIC-5 and 6) must reproduce the same bytes. The workspace sets `unsafe_code = "forbid"`, the host must obtain Google's attestation revocation list while outbound-only ([ADR-0012](0012-outbound-only.md)), and the registration schema is fixed only in EPIC-5.

## Decision
- **Q1, record encoding: a fixed binary layout.** A registry record is exactly 233 bytes, concatenated with no separators, length prefixes or padding:

  | Field | Bytes | Content |
  | --- | --- | --- |
  | domain tag | 32 | ASCII `gentle-remote/v1/registry-record`, no terminator |
  | counter | 8 | u64, big-endian |
  | prev digest | 32 | SHA-256 of the previous record's 233 bytes; 32 zero bytes for the first record |
  | devices digest | 32 | SHA-256 over the devices list (its encoding is host-internal; the phone treats it as opaque) |
  | host SE public key | 65 | the current host Secure Enclave key, a 65-byte uncompressed SEC1 P-256 (`0x04 \|\| X \|\| Y`) |
  | signature | 64 | raw `r \|\| s`, each 32 bytes big-endian (not DER, so a phone reproduces it without an ASN.1 parser) |

  - **Signed bytes:** the first 169 bytes (everything before the signature). The signature is ECDSA P-256 over SHA-256 of the signed bytes. Writers emit low-S signatures and verifiers reject high-S; the head digest binds the exact signature bytes, so the Rust and phone verifiers accept the same single encoding. Signer rule, which a verifier applies to every record: the first record (counter 1, zero prev digest) is signed by the key in its own key field; every later record is signed by the key in the previous record's key field. A record whose key field equals the previous one is an ordinary change; one whose key field differs is a rotation, signed by the key current before it and carrying the new key in the key field.
  - **Head digest:** SHA-256 of the full 233 record bytes, including the signature. This is the "canonical head record" of PROTOCOL.md: the record is the 233 bytes above, and `prev` of the next record is the same digest, so the chain and the pin use one digest definition.
  - **Versioning:** the layout is fixed by the tag. A different layout needs a new tag (`gentle-remote/v2/...`) and a superseding ADR; a verifier refuses a record whose tag is not one it knows, and never reads a record by length alone.
  - The layout has no proof-of-possession field: a rotation's proof of possession of the new key is checked when the record is written and is not part of the record bytes. Verifiers (host per-load check, bridge, phone) check only the signer rule and the chain, never proof of possession.
- **Q2, Secure Enclave and Keychain access:** *Superseded in part by [ADR-0017](0017-platform-agnostic-host-signing-key.md) (signer).* Through the widely used, maintained `security-framework` crate, version range `security-framework 3.x`. Our crates stay `unsafe_code = "forbid"`: no scoped unsafe exception and no helper process. The spike's `core-foundation` FFI and Swift helper ([spikes/04-bridge/keychain](../../spikes/04-bridge/keychain/RESULT.md)) are behavioural references only. If the hardware check finds the safe API cannot do what design B needs, the fallback order is: (a) a missing safe binding is upstreamed or added to a small safe wrapper crate, then (b) a separate ADR before any scoped unsafe or helper. The hardware check must confirm a presence-gated Secure Enclave key, the Keychain item ACL with two readers (host and extension), and a Secure Enclave key persisted the way design B needs.
- **Q4, attestation revocation list:** the host fetches Google's attestation revocation status list at registration time over HTTPS (outbound only), caches it for 24 h in memory only, never on disk (host process memory), so a same-user process cannot substitute an older list (a host restart refetches), and fails closed: with no fresh list (fetch failed and the cache older than 24 h or absent) it refuses the registration with a clear error and stores nothing. The pinned Google roots are updated with host releases.
- **Q5, registration schema:** EPIC-3 uses provisional internal registration types in an internal module, replaced when EPIC-5 fixes the wire schema. No wire commitment is made before EPIC-5.

## Consequences
- The pin library and the registry verifier share one record type and one digest function, tested against fixed byte vectors.
- A layout change is a superseding ADR, not a code change.
- Registration cannot succeed offline once the cache is stale; this is accepted.
- `security-framework` is a new dependency of the host; its ACL and Secure Enclave coverage is checked by the hardware checks in EPIC-3 (tasks T13 and T15 of [odd/tasks/epic-3-e2ee-pairing.md](../../odd/tasks/epic-3-e2ee-pairing.md)).
