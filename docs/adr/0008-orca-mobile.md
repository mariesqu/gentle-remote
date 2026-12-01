# ADR-0008: Adapt Orca Mobile
Status: Proposed; to be validated by EPIC-0B spike 5.

## Context
Orca's Expo app contains transport encryption, a connection supervisor, a pairing journal with recovery and ticket exchange, and recorded pairing goldens. Its screens and RPC layer target Orca's runtime, not Gentle's API.

## Decision
Build a new Gentle Mobile Expo app that reuses Orca's transport, pairing and connection supervision modules (vendored or as an extracted package, decided in 0B), with new Gentle screens over the generated v1 DTOs. Android ships first.

## Consequences
Screens are budgeted as new work. Reused modules keep attribution and are pinned; interop CI exercises them against the Rust host.

Changes require owner review and a superseding ADR.
