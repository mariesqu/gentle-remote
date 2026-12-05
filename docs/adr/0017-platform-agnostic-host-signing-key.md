# ADR-0017: Platform-agnostic host signing key
Status: Accepted 2026-12-05 (owner decision; supersedes the Secure Enclave signer of [ADR-0010](0010-authorization.md) design B and [ADR-0016](0016-epic-3-registry-and-attestation.md) Q2, for the signer only; answers the hardware check of T13 in [odd/tasks/epic-3-e2ee-pairing.md](../../odd/tasks/epic-3-e2ee-pairing.md), L15).

## Context
ADR-0010 design B has the host sign every registry record with a Secure Enclave P-256 key whose blob lives in a 0600 file, and ADR-0016 Q2 chose the `security-framework` 3.x crate to reach it with `unsafe_code = "forbid"`. The T13 hardware probe (`crates/host-signer/examples/se_probe.rs`, macOS) found that `security-framework` 3.7 can create and sign with a non-permanent Secure Enclave key, but offers no safe way to persist or reload it:
- the private external representation of the key is refused;
- a non-permanent key is not findable in the keychain (-25300);
- a permanent key fails with -34018 (`errSecMissingEntitlement`);
- `SecKeyCreateWithData` and `kSecAttrTokenOID` are not safely bound.

Design B's "blob in a 0600 file, reloaded into a fresh key" therefore cannot be built on safe Rust, and the owner added platform requirements, quoted verbatim:
- "I dont want to create the solution macos dependant, since the relay should be able to deploy in linux as well, so lets keep it platform agnostic".
- Asked how the host proves the owner's approval on any OS, the owner chose "Passphrase key, pluggable (Recommended)".
- "gentle-shell run in windos, linux and mac, so I beleive we should consider to keep same compability, so any machine can be pair with the phone app".

The supported host platforms are therefore macOS, Linux and Windows.

## Decision
- **Default host signer: a passphrase-encrypted key file.** The registry signing key is a P-256 key stored in a file encrypted with a passphrase (Argon2id plus XChaCha20-Poly1305, the RustCrypto `argon2` and `chacha20poly1305` crates; see the review status under Consequences). Presence means typing the passphrase at the local terminal for each pairing, revocation or rotation; nothing signs without it. It works the same on macOS, Linux and Windows. The passphrase is never read from the phone-facing channel.
- **Pluggable `Signer`.** The `Signer` trait keeps hardware backends (Secure Enclave, TPM, FIDO2 security key) possible later without changing the record format. The passphrase signer owns its passphrase prompt, so the trait does not mention passphrases.
- **Unchanged:** the 233-byte record format and registry verification (ADR-0016 Q1), the signer rule, low-S raw `r || s` signatures, the proof of possession of a rotation's new key.
- **Superseded, for the signer only:** the Secure Enclave path of design B (ADR-0010) and ADR-0016 Q2. Q2 stays relevant only if a macOS hardware backend is added later.
- **Key file format v1:** `magic "GRHK" || version u8 = 1 || m_kib u32 BE || t u32 BE || p u32 BE || salt[16] || nonce[24] || public_key[65] || ciphertext(32-byte scalar + 16-byte tag)`. The AEAD associated data is every byte before the ciphertext, so the parameters, salt, nonce and public key are authenticated. The public key is readable without the passphrase. The file is stored with 0600 on Unix and refused if it is a symlink, wider than 0600 or owned by another user.
- **KDF parameters:** Argon2id with m = 64 MiB, t = 3, p = 1 and a 16-byte random salt, all stored in the file header so they can be raised later. A production build refuses to open a file whose parameters are below these values; only test builds accept cheaper ones.
- **Minimum passphrase length:** 12 characters, asked twice at creation.
- **Windows file handling:** the file is written atomically (temp file in the same directory, then rename; creation installs it with a hard link so it never replaces an existing file) and a symlink or reparse point is refused (checked, then opened with `FILE_FLAG_OPEN_REPARSE_POINT`; the check that the opened file is the one checked compares length and last-write time only, best effort, because the volume serial number and file index are unstable in the standard library). The Unix mode and owner checks and the directory fsync are skipped: the key is passphrase-encrypted and the default location, the user's profile directory, has a user-only default ACL.

## Consequences
- The protection is weaker than hardware against same-user malware (keylogging, memory capture while signing, or capturing the typed passphrase). The owner accepted this weakness.
- The passphrase cannot be recovered: losing it means re-setup and re-pairing.
- A wrong passphrase and a key file modified before `open` (ciphertext, salt, nonce, parameters, or a different valid public key; all authenticated bytes) are indistinguishable by design and both report that presence was not given. A valid public key that changes **after** `open` is different: `sign` compares it with the key the signer was opened with, before any prompt, and reports `KeyFileCorrupt`. Only structural damage (magic, version, length, a public key that is not a curve point, parameters out of range) has its own error.
- The T15 trust anchor (a Keychain item with an ACL naming the host binary and the extension's reader) was macOS-only. Its platform-agnostic replacement was an open item here and is decided in the amendment of 2026-12-05 below.
- T24's attended Secure Enclave run is replaced by an attended passphrase run.
- Other host parts must now be checked for Windows. **Open items, no decision here:**
  - the bridge's Unix domain sockets would need Windows named pipes;
  - the socket-directory permission checks would need a Windows equivalent.
- Later hardening, not decided: a Windows ACL check of the key file (user-only DACL, owner) needs the `windows` crate's security APIs, which this workspace does not use under `unsafe_code = "forbid"`.
- Review status of the crypto crates, verified facts only: NCC Group reviewed the RustCrypto AES-GCM and ChaCha20-Poly1305 implementations for MobileCoin in February 2020 ([report](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/)), on an earlier release line than the `chacha20poly1305` 0.11 used here. `argon2` has no published formal audit, only community cargo-crev and cargo-vet reviews, and no open RustSec advisory. The external crypto review (EPIC-3 T26) must therefore cover `argon2` and the current `chacha20poly1305` line. `cargo audit` is not installed in the development environment, so the lock file was not scanned.
- New dependencies of the host signer: `argon2`, `chacha20poly1305`, `zeroize`, and `rpassword` for the no-echo terminal prompt.

## Amendment 2026-12-05: trust anchor (T15)
This replaces the open item above. Asked which trust anchor the host should use on all three systems, the owner chose "Phones are the anchor (Recommended)".

- **Decision:** the paired phones' pins (T12 `phone-pin`: head counter, digest and key) are the anchor. There is no local OS anchor item (no Keychain item, no ACL, no per-OS store).
- **Host behaviour:** the host refuses remote access when a connecting phone has seen a newer head or a different key. The terminal shows the registry key fingerprint at start.
- **Accepted limit:** a rollback is detected only when a still-trusted phone connects. Rollback of the registry file, or a rogue re-setup, by a same-user process is detected by phones, not locally.
- **Re-pairing** after a detected mismatch needs terminal confirmation plus the passphrase.
- **Follow-up, not decided here:** the Keychain anchor wording of ADR-0010 (anchor acquisition by the extension, T7) and of T17 no longer matches this decision and needs an owner-reviewed rework.

## Device-list encoding (host-internal, T14)
ADR-0016 Q1 leaves the encoding of the devices list host-internal (the phone treats the digest as opaque). Decided by the orchestrator under that rule; `crates/registry-writer` (`devices.rs`) is the single source of truth.

`devices_digest = SHA-256( "gentle-remote/v1/devices-list" || u32 BE count || entries )`

- Entries are sorted ascending by `fingerprint = SHA-256(approval key, 65 bytes SEC1)`; a duplicate key is refused.
- Entry: `approval key (65, SEC1 uncompressed) || level u8 (1 TrustedEnvironment, 2 StrongBox) || attestation_verified u8 (0 or 1) || label length u16 BE || label UTF-8 (at most 256 bytes, the raw label as `DeviceLabel::as_str` stores it) || allowlist count u16 BE || allowlist entries`.
- Allowlist entries are sorted ascending and unique, each `u8 length || method name ASCII`; a name is 1 to 64 bytes of `[a-z0-9._-]`; at most 256 names.
- A revoked device is absent from the list. T21 derives the revoked keys from the difference between consecutive lists.
- `decode` accepts only this canonical form (sorted, unique, no trailing bytes, flags 0 or 1, labels that `DeviceLabel::new` accepts unchanged), so one list has one encoding.

**Registry file** (one atomically written file, 0600 on Unix): `"GRRG" || version u8 = 1 || record count u32 BE || records (233 bytes each) || device list` where the device list is the exact encoding above, to the end of the file. Loading verifies the full chain with `gentle-remote-registry`, decodes the list strictly, and requires `SHA-256(list bytes)` to equal the head record's devices digest; any failure refuses (fail closed). A pairing, allowlist edit or rotation may not take the file over 4 MiB (`TooLarge`, decided before the owner is prompted); a revocation is exempt, because its device list only shrinks and one record is 233 bytes, up to a hard ceiling of 4 MiB + 64 KiB, which is also the most `load` reads, so revoking a device always remains possible. A symlink is refused, also when swapped in between the check and the open (`O_NOFOLLOW | O_NONBLOCK` and a check of the opened handle on Unix, `FILE_FLAG_OPEN_REPARSE_POINT` on Windows; mirrored from the host-signer blob reader, whose helpers are crate-private). It does not use the host-signer blob writer because that is capped at 16 KiB (sized for the 170-byte key file) and the chain grows with every change; the writer crate has an equivalent atomic writer (temp file in the same directory, fsync, rename, directory fsync on Unix; creation installs with a hard link so an existing registry is never replaced, so creation needs a file system with hard-link support, like the host-signer blob; without it `create` fails with `Io` and creates nothing, and no fallback is provided). If the directory fsync fails after the install the writer returns `DirSync`: the new registry is in place and the writer's state is updated (for `create`, which returns no writer, reopen with `open`).

**Future work, chain compaction:** the chain grows by 233 bytes per change and is never pruned, so a long-lived registry can reach the cap, after which only revocations work. Compaction (a checkpoint record that lets old records be dropped while phones' pins stay verifiable) is not designed here and needs its own decision.

**Writer rules:** the signer must hold the registry's current key; the registry is re-read and re-verified before every change; a rotation needs a proof of possession of the new key for the record's counter (`prove_rotation`), checked with `verify_rotation_pop` before the signer is asked; if signing fails, nothing is written. After each change the terminal prints the registry key fingerprint (SHA-256 of the 65-byte key, 16 groups of four lowercase hex characters, as `pairing::Fingerprint`). **One writer:** `apply` and `create` hold an exclusive advisory lock (`fd-lock`) on the sibling file `<registry>.lock` for their whole run, including the presence prompt; a second writer fails at once with `Busy`. The lock file is created 0600 and never removed. Immediately before the rename the writer re-reads the file and requires its head digest to equal the head the change was built on, otherwise `Conflict` and nothing is written (this also covers a writer that does not take the lock). A writer that has already seen a head (after `open` or a previous change) requires the reloaded chain to extend it: the head it saw must be in the new chain at its counter with the same record digest, otherwise `Rollback`, before the signer is called; a chain legitimately extended by another writer is accepted. The size is computed before the signer is called. Before install, the encoded file is decoded again and must equal what was signed. This is not a defence against a same-user process that rewrites the file and the phones' view together (ADR-0017 amendment: phones are the anchor).
