# ADR-0019: Host identity key storage and rotation

Status: Proposed (the owner accepts it at merge). Answers T22 of [odd/tasks/epic-3-e2ee-pairing.md](../../odd/tasks/epic-3-e2ee-pairing.md); the owner decisions of 2026-12-05 are quoted there (L20) and below. Implementation: `crates/host-identity` (`gentle-remote-host-identity`).

## Context

[ADR-0009](0009-e2ee.md) made the E2EE v2 host side a static X25519 key: every session's shared secret is DH(client ephemeral, host static), so the host identity key is the key a phone recognises the host by and the key that protects every session. ADR-0009 also names rotation as a mitigation and records the accepted residual (no forward secrecy, below). The phone learns the key at pairing from the Orca offer v2 QR (`publicKeyB64` in [PROTOCOL.md](../PROTOCOL.md) pairing; `crates/pairing/src/offer.rs`), an in-person channel, and the E2EE handshake refuses a ready with another key (`HostKeyMismatch`). [ADR-0017](0017-platform-agnostic-host-signing-key.md) made the host platform-agnostic (macOS, Linux, Windows), so storage must work on all three, and the approved-device registry (ADR-0016 Q1, ADR-0017) is the signed authority every paired phone already verifies through its registry pin (T12, `crates/phone-pin`; PROTOCOL "Registry head and phone pin"). T22 must rotate the host identity key on all three systems and tell already-paired phones the new key without re-pairing.

Two owner decisions (2026-12-05), quoted verbatim:

- Asked "T22 rotates the host identity key, the key the phone uses to recognise your computer and encrypt every session. Unlike the registry key, the host needs it for every connection without asking you. Where should it be stored on macOS, Linux and Windows?", the owner chose "Private file, 0600 (Recommended)". The option description: "A file only your user can read, written the same safe way as the registry key file, on all three systems. Simple and works on headless Linux. Same-user malware could read it (already an accepted risk elsewhere)."
- Asked "When the host identity key is rotated, how should already-paired phones learn the new one?", the owner chose "Signed handover (Recommended)". The option description: "The rotation is a signed registry change (your passphrase), naming the new host key. Phones already trust the registry key, so they accept the new host key on their next connection without re-pairing. The old key is refused afterwards."

## Decision

### Storage: a private file, loaded unattended

The host identity secret (a 32-byte X25519 scalar, [`StaticHostKey`](../../crates/e2ee/src/keys.rs)) is kept as a private file written through the host-signer blob helpers (`write_blob_new` for creation, `write_blob` for rotation, `read_blob` for loading): mode 0600 plus an owner check and `O_NOFOLLOW | O_NONBLOCK` opens on Unix, atomic writes with the no-follow identity check on Windows (the exact checks are those of the registry signing key file, ADR-0017 — the option's "written the same safe way"). It is loaded unattended, with no passphrase and no presence: the host needs the key for every connection, which is exactly what distinguishes it from the registry signing key. The location is chosen by the host binary (the user's profile directory, like the registry files).

File format v1 (the crate's `identity.bin` in tests; no production file has shipped, so no migration exists):

```text
magic "GRID" (4) | version u8 = 1 | public key (32) | secret key (32)
| handover count u32 BE | handover entries (202 each)
```

The stored public half is checked against the secret's public half at load, so a file whose halves were swapped or edited is refused as corrupt. Creation never replaces an existing file (hard-link install, as for the registry); rotation replaces the file atomically, so a reader sees the old identity or the new one, never a partial file.

### The handover statement: separate from the registry, signed by the registry key

A rotation produces one domain-separated, fixed-layout handover statement, signed by the CURRENT registry key through the `Signer` (the passphrase is asked once per rotation; this is the "signed registry change" of the owner decision, and presence fails closed: nothing is written if signing fails or presence is not given). It binds:

| Field | Bytes | Content |
| --- | --- | --- |
| domain tag | 34 | ASCII `gentle-remote/v1/host-key-handover`, no terminator (the purpose tag) |
| head counter | 8 | u64, big-endian |
| head digest | 32 | the head record digest of the registry head the rotation accompanies |
| old host public key | 32 | the X25519 public key being retired |
| new host public key | 32 | the X25519 public key taking over |

The signature is ECDSA P-256 over SHA-256 of the statement bytes (the p256 crate prehashes), as raw low-S `r || s` — exactly the registry's signature form, produced by the same `Signer`. The signed bytes are the 138 statement bytes; nothing is hashed or signed beyond them.

**It is a separate statement, not a registry record.** ADR-0016 Q1 fixes the registry record at exactly 233 bytes with five fields (counter, prev digest, devices digest, key, signature); adding a host-key field would change the fixed layout and the head digest every phone pin depends on, which needs a superseding ADR and a phone update — and the host identity key is not a device, so it has no place in the devices digest either. A separate statement changes nothing in Q1 while reusing what the registry already established: the authority of the registry key and the phone's verified chain. "Accompanies": the statement names the registry head (counter and digest) current when the rotation was signed; no registry record is appended, so the registry head does not move and nothing invalidates the statement when the registry changes afterwards.

The signer must be the registry key current at the head the statement names (the host checks this before signing; a phone takes the key from the record at the named counter, on its verified chain). `verify_handover(registry_key, statement, signature)` is pure Rust in `gentle-remote-host-identity`, so the phone side (EPIC-5/6) reuses the same bytes and the same check; it refuses a wrong domain tag, a handover whose old and new keys are the same, a high-S signature and any bad signature.

### Phone behaviour

The phone stores one host public key (32 bytes, alongside its registry pin), pinned at pairing from the Orca offer QR and never re-set by the operator afterwards; only a verified handover moves it, and the only other way to replace it is to remove the host and pair again (the same rule as the registry pin).

On every connection the E2EE handshake presents the host key, and the phone accepts it only if it equals the pinned one. When it differs, the phone requires a handover before anything else: the host serves its stored handover entries through `host.info` (provisional per ADR-0016 Q5; the wire field is an open item below). The phone accepts an entry only when all hold:

1. it has just verified the registry chain through its registry pin (the existing `phone-pin` check, unchanged), and the entry names a head on that chain: the statement's bound counter AND head digest must both match the record at the statement's counter on the phone's verified chain — a correctly signed statement that pairs one record's digest with another record's counter names a head that is not on the chain and is refused. The phone holds that record only if the named counter is at or after its pin's counter — a phone whose pin is newer than a needed handover's head never received that record, cannot verify the entry, and refuses the host; re-pairing is the only way out (see Consequences for the window);
2. the signature verifies with the registry key current at that head (the key field of that record) — `verify_handover`;
3. the entry moves exactly from the phone's pinned host key.

The phone applies the served entries in order (they chain old → new), moves its pinned key to the new one, and continues. A phone behind by several rotations catches up through the served entries without re-pairing. **The old key is refused afterwards**: it no longer equals the pinned key, so a host presenting it fails the handshake check, and a replayed handover is refused because it no longer moves from the pinned key.

### Old-key retirement, and live sessions

The old secret key is not kept: the rotation writes the new key file atomically, and the old key is gone the moment the rotation lands. What survives of the old key is public data only — the signed handover entries (old public key, new public key, the bound head and the signature; no key material), which the file keeps so the host can serve them. The host keeps the most recent 16 entries (`MAX_HANDOVERS`); a phone behind more rotations than that must re-pair (each rotation asks the owner's passphrase, so this is many deliberate owner actions). An identity file that declares a handover count above the cap is refused at load whatever its length: the count is checked against `MAX_HANDOVERS` before any length arithmetic, and the size check uses checked arithmetic, so a hostile count in a short or truncated file cannot overflow it on any platform.

Live sessions are untouched: their session keys were derived at handshake time, so they run until they end, and a rotation does not close or re-key them. New handshakes use the new key only — the host cannot complete a handshake as the old identity because it no longer holds the old secret.

### Rotation procedure

`HostIdentityStore::rotate(signer, head)` loads the current identity, requires the signer to hold the registry key current at `head`, generates a new key, builds the statement bound to `head` and the two public keys, and has the `Signer` sign it (the passphrase prompt; nothing is written on any sign error, and the file keeps the old key byte for byte). After the prompt the file is re-read and must be unchanged (`Conflict` otherwise); the store takes no lock, so the host must not run two rotations at once — rotation is a single owner terminal procedure. The new file (new key, appended entry) is written atomically; on the directory-fsync failure the new identity is in place and loadable and the error says so. The terminal prints the registry key fingerprint after the change, as for every registry change.

### No forward secrecy (ADR-0009 reminder)

Rotation does not change ADR-0009's accepted residual: the new key is again a static host key. A leaked host secret plus recorded traffic still decrypts past sessions and allows host impersonation to paired phones; rotation bounds the exposure window but adds no forward secrecy. Only the wire change ADR-0009 names (an ephemeral host key in `ready`) fixes it; the Rust handshake type keeps the hook.

## Consequences

- Same-user malware can read the identity file and impersonate the host to new sessions (accepted by the owner, quoted above: "already an accepted risk elsewhere" — the same boundary as the passphrase signer's, without even the passphrase). OS-backed storage remains the mitigation; there is none on a headless Linux host.
- Rotation needs the passphrase, so it cannot happen unattended; a failed or cancelled prompt changes nothing.
- Phones that connect after a rotation move to the new key without re-pairing, including phones offline across the rotation and phones behind several rotations.
- The pairing race: an invitation QR carries the host key current when it was built; a rotation between the QR and the terminal confirmation leaves the new phone pinned to the old host key with a registry pin newer than the handover's head, so it cannot verify the handover and must re-pair. The window is one pairing, and the owner must run a rotation concurrently with it; accepted.
- The registry is unchanged: no record type, no record, no change to ADR-0016 Q1, and the registry writer does not know about host identity rotations.
- `gentle-remote-host-identity` depends on `gentle-remote-e2ee` (`StaticHostKey`), `gentle-remote-host-signer` (`Signer`, blob helpers), `gentle-remote-registry` (`VerifiedHead`), `p256`, `getrandom`, `zeroize` — all already in the lock file; no new crypto primitives. The Windows `cargo check` of the crate runs clean here (its dependency tree pulls no `aws-lc-sys`); the workspace-wide Windows check stays blocked as ADR-0018 records.
- Open limits, deliberately: the store does not lock (the host must serialize rotations), and the handover entry cap is 16.

## Open items

- The EPIC-5 wire schema for serving handover entries through `host.info` (provisional per ADR-0016 Q5: internal types now, no wire commitment before EPIC-5).
- The phone implementation (EPIC-5/6): storing the pinned host key, applying served entries, and the refusal screen when a needed handover cannot be verified or the presented key is neither pinned nor reachable by a verified handover.

Changes require owner review and a superseding ADR.
