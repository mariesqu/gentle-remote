# ADR-0004: Shared runtime
Status: Superseded by [ADR-0015](0015-attach-to-gentle-shell-cli.md) (2026-12-01).

## Context
In Gentle Desktop, session event handling is coupled to GPUI `Window`/`Context` (`crates/app/src/features/session/events.rs`), and `state.rs` mixes the desktop state machine with backend models. `core` alone is insufficient for a second client.

## Options
1. Extract a single session owner into a GPUI-free runtime crate in `gentle-shell-gpui`; desktop becomes one client.
2. Run a parallel runtime for remote clients (rejected: duplicates session ownership, forbidden by AGENTS.md).
3. Proxy remote clients through GPUI entities (rejected: couples remote to UI thread).

## Decision
Option 1. The extraction is done as behavior-preserving, upstream-PR-shaped commits on a local branch; nothing is pushed until the owner approves. Milestone M1 (owner plus subscription) unblocks the walking skeleton.

## Consequences
Desktop regression suite gates every commit. The runtime crate must not depend on GPUI (CI check). tokio and the GPUI executor are bridged at the app boundary, proven in 0B.

Changes require owner review and a superseding ADR.
