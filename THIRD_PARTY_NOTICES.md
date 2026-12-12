# Third-party notices

## Orca

[Orca](https://github.com/stablyai/orca.git) is pinned at `8e2fc8760f659832fbe5e1d948526348839034f4`. The unmodified phone transport, E2EE, pairing and reconnect modules and their source closure are in [vendor/orca/](vendor/orca/). Gentle Remote also uses the unmodified Orca relay server, deployed with [deploy/relay/](deploy/relay/) or [deploy/relay-docker/](deploy/relay-docker/) as described in [ADR-0002](docs/adr/0002-reuse-orca-relay.md).

The following is Orca's full MIT licence, also shipped as `LICENSE` with the snapshot.

```text
MIT License

Copyright (c) 2026 Lovecast Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Orca relay contract (Rust port)

`crates/relay/src/proof.rs` is a Rust port of the host-proof transcript and check from Orca's `@orca-cloud/relay-contract` package (`host-proof-transcript.ts`) and its desktop host check (`relay-host-proof.ts`), at the pinned commit above. Orca is MIT licensed, © 2026 Lovecast Inc.; the full notice is reproduced above.

## Gentle Shell

[Gentle Shell](https://github.com/Gentleman-Programming/gentle-shell) (Gentleman Programming) is the host application Gentle Remote attaches to. [`spikes/04-bridge/gentle-shell-hook.patch`](spikes/04-bridge/gentle-shell-hook.patch) is a spike-only patch that contains Gentle Shell source (a permission-pending hook in `extensions/gentle-ai.ts`); it is not part of any shipped build.

[`integrations/gentle-shell/remote-decision-hook.patch`](integrations/gentle-shell/remote-decision-hook.patch) is a patch against Gentle Shell commit `77e6c485c61e2ae01b6584c7c849dfafabedc9c9` that adds the remote decision hook (it includes `lib/remote-decision-hook.ts`, changes to `extensions/gentle-ai.ts` and the `ask_user` extensions, and tests). It contains and modifies Gentle Shell source, so it is a derivative of Gentle Shell and is covered by Gentle Shell's licence (MIT; see the upstream repository for the terms and copyright holders). It is proposed upstream and not yet part of Gentle Shell; see [integrations/gentle-shell/README.md](integrations/gentle-shell/README.md). [docs/UPSTREAM_AUDIT.md](docs/UPSTREAM_AUDIT.md) records the Gentle Shell root licence as MIT (pinned commit `d351ebc`); see the upstream licence for its current terms and copyright holders.

## Gentle Mobile dependencies

See the [Gentle Mobile direct dependency licence list](apps/gentle-mobile/README.md#orca-source-and-attribution), including `tweetnacl` (Unlicense), `smol-toml` (BSD-3-Clause) and `typescript` (Apache-2.0).
