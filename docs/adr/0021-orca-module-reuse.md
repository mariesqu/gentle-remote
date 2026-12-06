# ADR-0021: Orca module reuse for Gentle Mobile and interop CI

Status: Accepted (owner decision 2026-12-06; effective at merge)

## Context

[ADR-0008](0008-orca-mobile.md) calls for pinned, attributed Orca transport, encryption, credential, reconnect and pairing reuse in the new Gentle Mobile app, with Rust interoperability coverage. This ADR addresses EPIC-4 T2 (S1, S7); it does not change the relay, the wire protocol, or session ownership. [ADR-0006](0006-reuse-core.md) is superseded by [ADR-0015](0015-attach-to-gentle-shell-cli.md); this is not an extraction of Gentle Shell state mapping.

[The T1 evidence](../../odd/tasks/epic-4-walking-skeleton.md#l4) includes a successful TypeScript check, a 2.6 MB Hermes export, a 63,929,558-byte debug APK, and an Android 14 dev-client emulator self-check that loaded Orca modules and round-tripped a fixture with native libsodium. It did not open a socket, test live pairing, or validate release size. Expo Go is not a substitute for the dev client.

Today `resolve-orca.cjs` requires a clean checkout at `8e2fc8760f659832fbe5e1d948526348839034f4`: `GENTLE_REMOTE_ORCA_DIR`, then `spikes/.upstream/orca` in the current worktree, then that path in the main worktree. Metro watches that checkout, maps `@orca-mobile/*` and resolves its bare imports from Gentle Mobile; TypeScript uses an in-memory config for the same alias and dependency types. The EPIC-3 T23 [Node harness](../../packages/interop-harness/README.md) uses the same lookup, but archives the commit into temp and installs from Orca's mobile lockfile with scripts disabled. The checkout is Git-ignored and is not present in a fresh clone or ordinary CI checkout, so neither consumer works there today without external provisioning.

## Options

| Option | Pros | Cons |
|---|---|---|
| **1. Vendor the exact closure** | Fresh clones get the same source bytes for both consumers. Preserve relative paths; no package build or Orca checkout at build time. SHA-256 manifest and commit comparison make provenance and local drift reviewable. | Adds ~4.65 MB of source before licence and harness metadata, mostly type-reachable files, plus Git history. Needs a generator and required CI check. Initial review is substantial; upgrades require explicit re-vendor PRs. |
| **1b. Vendor the runtime slice only** | Metro needs only the 65 unchanged runtime files. A generated declaration boundary lets the app typecheck without shipping the upstream type-source tree. | Raw source does not typecheck; direct type dependencies expand to the full closure. The tested declaration boundary still adds 399 files and needs the full graph and a reproducible emit step for upgrades. |
| **2. Extract a package** (e.g. `packages/orca-transport`, workspace or internal registry) | Stable entry points and dependency/peer contracts for Metro, TypeScript and Node; can hide layout from consumers and, with a declaration build, avoid exposing the whole type graph to them. | An unmodified source package still needs the same closure. Trimming it or emitting declarations introduces a build and API/adapter decisions; review must cover both upstream diffs and packaging output. Publishing adds release coordination and registry availability; workspace packaging still needs reproducible source acquisition. |
| **3. Pin an Orca Git submodule** | Git records upstream identity directly; no copied blobs in the Gentle tree and no new extraction layer. Existing alias and harness archive/install can largely remain with a different root. | Requires recursive checkout and upstream access for builds. Fetches/checks out a whole unrelated app, not just this slice; Metro must still watch the external app tree and isolate dependency resolution. The gitlink diff is small but hides changes; reviewers must inspect the upstream diff and enforce clean content. |
| **4. Keep the external-checkout lookup** (baseline) | No source in this repo; works in provisioned worktrees. The app checks the pin and source cleanliness; the harness already archives immutable commit bytes. | Fresh clones and CI lack the ignored checkout. Environment/machine-dependent provisioning remains a prerequisite, and Metro/TypeScript still need cross-checkout resolution. Review and discovery of changed files are manual when the pin moves. |

Every option must preserve Orca's full MIT notice (© 2026 Lovecast Inc., root `LICENSE` at the pin) with copies and substantial portions, including in redistributed app notices. Keep applicable dependency notices separately. Under [ADR-0014](0014-upstream-divergence.md) and the [upstream strategy](../UPSTREAM_STRATEGY.md), pin upstream, isolate adapters, keep patches minimal, require interoperability evidence before upgrades, and get owner review for divergence or a superseding ADR. An internal package or submodule does not remove these obligations.

## Runtime-only experiment

In two isolated `/tmp` workspaces, copied the app config and installed dependencies, and copied only inventory-selected Orca files from the verified pin. The copied resolver used `GENTLE_REMOTE_ORCA_DIR` as the source root: the real resolver would reject a partial snapshot because it requires a clean Git worktree at the pin. The app config, typecheck command and Metro alias otherwise stayed unchanged for the corresponding checks. No upstream source was edited.

| Variant | Orca files / physical lines | Result |
|---|---:|---|
| **Runtime source only** | 65 / 6,260 | `pnpm typecheck` exited 1: 26 missing-module TS2307 diagnostics and 23 implicit-any TS7006 diagnostics from missing contextual types. Android Metro export exited 0: 780 modules, 2.6 MB Hermes output, with the existing `@noble/hashes/crypto.js` resolution warning. |
| **(a) Add directly required files to a fixed point** | 81 / 9,878 after round 1; **1,274 / 124,262** at round 12 | The first round added 16 files and still had 216 diagnostics. Adding each reported missing local module (including side-effect imports, TS2882) reached the full inventory. `pnpm typecheck` then exited 0 with no diagnostics: no independent type errors remained. |
| **(b) Generated declaration boundary** | 399 reachable declarations / 35,712; **464 / 41,972** including runtime source | TypeScript declaration-only emit from the full graph exited 0; the first full-graph emit produced 1,273 declarations / 71,774 lines. Kept only the 399 declarations reported by the app compiler and pointed the app TypeScript alias at an isolated declaration tree. App typecheck exited 0 under existing settings. A separate `skipLibCheck: false` run exited 1 with 73 diagnostics in installed dependency/compiler declarations and none in the generated boundary. |
| **(c) Exclude vendor from the TS project** | 65 / 6,260 | Keeping app-only roots and adding `exclude` for Orca left the same 49 diagnostics: imported `.ts` still enters the program. `skipLibCheck` only applies to declarations; disabling checks across the app is not a substitute for a typed boundary. |

The Metro result proves the runtime slice bundles for the current Android entry point, not that Android relay traffic or T23 passed. The smallest passing app typecheck used the generated declarations (~66% fewer lines than full source), but still required a 399-file boundary and full-source generation. Both experiment directories were removed by the test runner and verified absent.

## Decision

Decision record (2026-12-06): The owner chose "Copy Orca's files in, unchanged (Recommended)". The option description was: "1,274 files, 124k lines, 4.65 MB, byte-identical to the pinned Orca version, with its MIT licence and a checksum list; an automatic check blocks any edit. Simplest and fully reproducible; Orca upgrades are one re-copy PR."

**Option 1: vendor.** Use one byte-for-byte snapshot under `vendor/orca/<full-sha>/` with the original directory layout, root licence and an exact path and SHA-256 manifest. The fixed-point check shows why unmodified source-to-source consumption needs the full closure: the first 16 missing files lead to the whole shared contract graph. Option 1b bundles successfully, but the passing declaration variant is not a small type set: it adds 399 files and requires checking the full graph to regenerate them. Prefer the ~4.65 MB byte-for-byte import over introducing declaration generation and two resolution paths now. Revisit 1b if narrower entry points or a verified declaration roll-up materially shrink the boundary. Both consumers should use one verified source pin; do not carry parallel source copies or a silent fallback to the interim lookup. Keep Gentle-specific integration outside the snapshot.

Generate from Git blobs at the reviewed commit, not from working files. Required CI should check manifest completeness and hashes on every build and verify the exact path set and bytes against the approved upstream commit in a provenance job using an explicitly provisioned upstream source (read-only checkout or trusted mirror); a self-consistent edit of both files and manifest is not proof. Disallow extra, missing or changed files, including local edits. Normal build/test resolution uses only the in-repo source; upstream access belongs to provenance verification and re-vendoring, not Metro or T23.

Assign a maintainer to monitor Orca advisories and changes touching the closure, and track locked dependencies separately. For a fix, open an explicit (expedited if security-sensitive) re-vendor PR with old/new SHAs, upstream diff scoped to the closure, path and hash deltas, licence and dependency/patch changes, and fresh test evidence. Machine-check unchanged imported bytes; reviewers inspect the closure boundary, security-relevant upstream changes and Gentle integration. Do not hot-edit vendored files; seek an upstream fix or owner-reviewed, separately tracked divergence if a pin upgrade cannot supply it.

**Orca patches.** Do not apply the twelve patches from [L4](../../odd/tasks/epic-4-walking-skeleton.md#l4) to Gentle Mobile by default. The React Native WebSocket opt-in `orcaBinaryAsBase64` yields `{base64}` in Orca's patched runtime, but `websocketPayloadToUint8` also handles stock React Native `ArrayBuffer`. This is source-level compatibility, not proof of Android relay parity. Before confirming omission, check live binary E2EE frames through stock RN and compare against the patched path for correctness and performance (throughput, latency and allocations). If needed, propose the smallest WebSocket-only dependency patch outside the snapshot with owner review, upstream provenance and regression evidence. Do not inherit the unrelated Fabric changes; revisit the iOS-only sodium patch if iOS enters scope. Independently check dependency security advisories; lack of a transport dependency on patched behavior is not evidence a vulnerable dependency is safe.

## Attribution and originality

The MIT notice ships with every copy: the snapshot's `LICENSE`, [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md), and an in-app open-source licences screen planned for EPIC-6. Gentle Mobile uses no Orca UI, names, icons, screens or text. After v1, as the owner chose, replace the vendored phone plumbing with our own implementation using the Rust host E2EE v2 implementation and golden vectors as the reference.

## Consequences

Implementation follows in [EPIC-4 T27–T31](../../odd/tasks/epic-4-walking-skeleton.md#tasks). Estimates are authored lines, excluding unchanged upstream files and generated manifests:

| Follow-up | Lines |
|---|---:|
| Add a deterministic re-vendor script and tests: declare roots, resolve platform and type edges, preserve paths and licence, emit the SHA/checksum manifest; fail on missing/unexpected inputs. | ~130–200 |
| Add required integrity and provenance CI with positive and drift-rejection tests. Keep the provenance fetch out of application builds and test setup. | ~70–110 |
| Switch `resolve-orca.cjs`, Metro watch/alias and the TypeScript project wrapper to the same in-tree pin. Keep app-local lazy entry, Gentle's locked Node dependency resolution and explicit dependency types. Update app instructions and release notices. | ~50–90 |
| Switch EPIC-3 T23 `prepare-orca.sh` and `resolve.mjs` to the same snapshot, staging only needed inputs in system temp. Preserve the owner-approved frozen Orca mobile lockfile/install with scripts disabled: carry its unchanged install metadata and referenced patches separately, or seek owner approval before changing dependency policy. Keep the Node secure-random shim test-only and preserve TS resolution and the Rust interop assertions. | ~70–120 |
| From a clean clone, run Android typecheck, Metro export, dev-client build and emulator check, and run T23 with the Rust host in CI; add live Android relay binary frame/parity coverage. T23 uses direct loopback and cannot replace the latter. | ~100–160 |

### Snapshot maintenance

From the repository root, re-vendor with `node scripts/vendor/orca.mjs vendor "$ORCA_CHECKOUT" 8e2fc8760f659832fbe5e1d948526348839034f4`, where `ORCA_CHECKOUT` points to the clean upstream checkout. An identical snapshot is left untouched; a drifted snapshot is refused, not overwritten. Provenance uses the upstream commit date for repeatability.

Run `node scripts/vendor/orca.mjs verify` to check integrity without the upstream checkout. This is suitable for a CI step but does not independently prove upstream provenance. CI wiring pending owner decision.

## Pinned closure

Static local-source inventory for the eight Orca imports in [the T1 app-local entry](../../apps/gentle-mobile/src/self-check-modules.ts) plus the three [T23 imports](../../packages/interop-harness/interop.mjs), at `8e2fc8760f659832fbe5e1d948526348839034f4`. Rows count physical newlines (`wc -l`) in the pinned checkout. Following explicit type imports as well as value imports brings in much of Orca's shared contract tree, even though Metro does not bundle it as app logic. `R` marks files reached without following explicit `import type`/`export type` edges (static runtime candidates, not measured bundle membership); `T` marks the rest. No matching Android/native filename variants were found for these paths. This is a static inventory of the current roots, not a compiler/bundler trace or a claim about future roots. Confirm the real typecheck and bundle on the generated snapshot. The licence and harness install metadata/patches are separate from the module count.

**1,274 source files, 124,262 lines, 4,647,224 bytes**; 65 runtime candidates (6,260 lines, 219,867 bytes), and 1,209 further type-reachable files (118,002 lines, 4,427,357 bytes).

[Full per-file inventory with line counts](0021-orca-closure-inventory.txt).
