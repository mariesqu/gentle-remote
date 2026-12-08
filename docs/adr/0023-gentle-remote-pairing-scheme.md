# ADR-0023: `gentle-remote://` pairing scheme

Status: Accepted 2026-12-08

## Context

`gentle-remote pair` printed and QR-encoded `orca://pair?code=<Orca v2 offer>`, Orca's own wrapper. The owner asked for branding:

> "we should use something like gentle:// to keep the branding".

## Decision

> Pairing links use "gentle-remote:// (recommended)" instead of `orca://`.

- The host emits `gentle-remote://pair?code=<code>`. The code is the unchanged Orca v2 offer (unpadded base64url JSON), byte-identical to before; only the URL wrapper changes.
- Host and app parsers accept `gentle-remote://pair?code=`, the legacy `orca://pair?code=` and a raw code, with the same rules (case-insensitive scheme, exact host `pair`, optional `/`, no other path, `code` query or `#` fragment as Orca's parser).
- The app rewrites only the `gentle-remote://` scheme to `orca://` before the vendored Orca `parsePairingCode`, so Orca's validation is unchanged and no vendored file is edited.
- The app registers `gentle-remote` as a second Expo scheme next to `gentle-mobile`. Scanning and link handling are separate work.

## Consequences

- Orca's own app will not open these links. That is not a target: Gentle Mobile has no Orca UI.
- This is a deliberate wrapper-only divergence from Orca, recorded per [ADR-0014](0014-upstream-divergence.md). The payload, relay and E2EE wire are unchanged.
- Existing `orca://` codes and raw codes keep working.
