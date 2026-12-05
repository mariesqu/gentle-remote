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
- The T15 trust anchor (a Keychain item with an ACL naming the host binary and the extension's reader) is also macOS-only. Its platform-agnostic replacement must work on macOS, Linux and Windows and is an **OPEN item**, decided before T15 starts. This ADR does not decide it.
- T24's attended Secure Enclave run is replaced by an attended passphrase run.
- Other host parts must now be checked for Windows. **Open items, no decision here:**
  - the bridge's Unix domain sockets would need Windows named pipes;
  - the socket-directory permission checks would need a Windows equivalent.
- Later hardening, not decided: a Windows ACL check of the key file (user-only DACL, owner) needs the `windows` crate's security APIs, which this workspace does not use under `unsafe_code = "forbid"`.
- Review status of the crypto crates, verified facts only: NCC Group reviewed the RustCrypto AES-GCM and ChaCha20-Poly1305 implementations for MobileCoin in February 2020 ([report](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/)), on an earlier release line than the `chacha20poly1305` 0.11 used here. `argon2` has no published formal audit, only community cargo-crev and cargo-vet reviews, and no open RustSec advisory. The external crypto review (EPIC-3 T26) must therefore cover `argon2` and the current `chacha20poly1305` line. `cargo audit` is not installed in the development environment, so the lock file was not scanned.
- New dependencies of the host signer: `argon2`, `chacha20poly1305`, `zeroize`, and `rpassword` for the no-echo terminal prompt.
