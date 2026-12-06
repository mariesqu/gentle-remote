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

## Gentle Mobile dependencies

See the [Gentle Mobile direct dependency licence list](apps/gentle-mobile/README.md#orca-source-and-attribution), including `tweetnacl` (Unlicense), `smol-toml` (BSD-3-Clause) and `typescript` (Apache-2.0).
