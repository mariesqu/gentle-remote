# ADR-0008: Adapt Orca Mobile
Status: Accepted 2026-12-03; EPIC-0B spike 5 GO ([evidence](../../spikes/05-android/RESULT.md)).

## Context
Orca's Expo app contains transport encryption, an endpoint supervisor (`mobile-endpoint-supervisor*`), a pairing journal with recovery and ticket exchange (`mobile-relay-pairing-journal*`), a direct-upgrade journal, a reconnect controller and recorded RPC goldens. Its screens and RPC layer target Orca's runtime, not Gentle's API.

## Decision
Build a new Gentle Mobile Expo app that reuses Orca's transport, encryption, relay credential, reconnect and pairing modules, with new Gentle screens over the generated v1 DTOs. Android ships first. Spike 5 found no runtime `src/main` import in `mobile/app` or `mobile/src` (the closure reaches `src/shared` only; those files are vendored with the pinned SHA and licence notice) and no pairing wire change: host-side confirmation is host-local, and the approval key is registered as an application-layer message over the established E2EE v2 channel. The approval key is a P-256 Android Keystore key created by a local Expo module we write (Orca's phone has no device-proof key; `registerDeviceKey` is Ed25519-only). Vendoring versus an extracted package is decided in EPIC-4. The spike ran an import-closure analysis, not a standalone Expo build; EPIC-4 starts with that build. `react-native-libsodium` needs a dev client, not Expo Go.

## Consequences
Screens are budgeted as new work. Reused modules keep attribution and are pinned; interop CI exercises them against the Rust host.

Changes require owner review and a superseding ADR.
