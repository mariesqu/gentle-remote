# Gentle Shell remote decision hook

`remote-decision-hook.patch` adds a small hook to [Gentle Shell](https://github.com/Gentleman-Programming/gentle-shell) so a paired phone can answer permission prompts and questions. It is a `git diff` from Gentle Shell commit `77e6c485c61e2ae01b6584c7c849dfafabedc9c9` (2026-12-02), 8 files, +661/−23, including the new `lib/remote-decision-hook.ts` and tests.

## What it does
- Gentle Shell offers Normal-mode tool permission prompts and `ask_user` questions to registered listeners.
- The `gentle-remote-bridge` extension is such a listener: it offers each prompt or question to the paired phone.
- The first resolver wins: the terminal or the phone. The other side's prompt closes by itself.
- A phone "allow" never records a session path grant (no "always allow"); the phone answers only that one request.
- Auto and YOLO permission modes are never offered to the phone.
- The bridge verifies each phone decision (device signature, request digest, expiry) against the signed registry before it resolves anything.

## When you need it
Without this patch Gentle Shell still works with Gentle Remote for pairing, the live session view and replies. **Approvals from the phone need it.** Without it the phone's `permission.respond` has nothing to resolve.

## Status
Proposed upstream, pending review by the Gentle Shell maintainers (Alan / Gentleman Programming). It is **not yet in Gentle Shell**, so you have to apply it yourself.

## Apply it
```sh
git clone https://github.com/Gentleman-Programming/gentle-shell
cd gentle-shell
git checkout 77e6c485c
git apply <repo>/integrations/gentle-shell/remote-decision-hook.patch
pnpm install
```
`<repo>` is your checkout of this repository. Check first with `git apply --check`. The patch is made against the commit above; on a newer Gentle Shell it may need adjusting.

## Run it with the bridge
Start the patched Gentle Shell with the bridge extension and two environment variables, as absolute paths to the **same files** `gentle-remote serve` uses (`--registry-file`, `--identity-file`):
```sh
export GENTLE_REMOTE_REGISTRY_FILE='<your config dir>/approved-devices'
export GENTLE_REMOTE_IDENTITY_FILE='<your config dir>/host-identity'
GENTLE_PI_AGENT_HOME='<gentle-shell-agent-dir>' node bin/gentle-shell.mjs -e <repo>/packages/gentle-remote-bridge/src/extension.ts
```
Also start `gentle-remote serve --allow-phone-input`. Details: [Phone approvals and replies](../../docs/runbooks/serve.md#phone-approvals-and-replies). [scripts/demo/run-demo-gentle-shell.sh](../../scripts/demo/run-demo-gentle-shell.sh) wraps this.

## License
The patch modifies Gentle Shell, which is MIT licensed (see the upstream repository for its licence and copyright holders). The patch itself is a derivative of that code and is offered under the same terms. See [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).
