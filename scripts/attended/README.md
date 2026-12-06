# T24: attended registry run

From the repository root in **Terminal on the Mac**, run:

```sh
bash scripts/attended/t24.sh
```

Allow about **2–5 minutes** once the Rust toolchain and locked dependencies are
available locally. A first build can take longer. Use two throwaway
passphrases of at least 12 characters; don't reuse a real password. Passphrase
input is not echoed. **Press Return after each passphrase**: this is terminal
input, not a system dialog. On macOS and Linux the prompt uses the controlling
terminal, not stdin. Redirecting stdin does not prevent prompting; without a
controlling terminal, signing is cancelled.

| Step | What to do and what to expect |
| --- | --- |
| AT1 | Type a new passphrase, press Return, then type it again and press Return. Setup prints the registry key fingerprint. |
| AT2 | Type the AT1 passphrase and press Return to pair synthetic `phoneA`. |
| AT2b | No input. Save the pin as of the pairing record. |
| AT3 | At the passphrase prompt for `phoneB`, press **Ctrl-C** instead of typing a passphrase. The pairing stops, the two SHA-256 values match, and the script compares the bytes before proceeding to AT4. |
| AT4 | Type the old passphrase and press Return. Type a different new passphrase and press Return, then repeat the new passphrase and press Return. The start check must report the new fingerprint, and the pre-rotation pin must still be accepted. Neither check prompts. |
| AT5 | Type the new AT4 passphrase and press Return to revoke `phoneA`. Enter it again and press Return to re-pair `phoneA` with new synthetic keys. |
| AT6 | No input. A second, independent fixture registry is swapped in; the original pin must refuse the other lineage or a fork. |
| AT7 | No input. The fixture registry and active key are wiped; start must refuse with all devices unpaired. |

Read the final `OBSERVED` summary. A failed step makes the script exit nonzero
and marks the remaining ceremony steps `SKIPPED`; use a fresh run for a retry.
The script accepts no arguments or exactly `--self-check`. Any other argument,
including an empty string, prints usage and exits 2 before prompting. The transcript is under
`scripts/attended/evidence/t24-<UTC date>-<pid>.txt` (git-ignored). The script
prints `Removed state:` at exit unless you run with `KEEP=1`, which is for
debugging disposable fixtures only. To keep the transcript outside the
worktree, set `T24_EVIDENCE_DIR` to an existing directory.

The binary is a Cargo example of the non-publishable test-only
`gentle-remote-attended-run` crate. This run uses no keychain, real phone,
relay, or Android attestation. A file in the fixture directory stands in for
the phone's independently held pin; the script does not swap it. Rotation is
a sequential test ceremony, not a crash-recoverable deployment procedure.

For the same assertions without prompts, run
`bash scripts/attended/t24.sh --self-check`. It uses the passphrase signer
with test-only KDF parameters and scripted responses, including a simulated
cancellation for AT3. The example's `--cancel-prompt` simulates cancellation
for `pair` or `rotate`. AT4 checks that a wrong passphrase (exit 23, presence
not given) and cancellation (exit 20) both leave the registry unchanged and
allow a correct rotation in the same directory. Self-check-only AT5a checks
exit 23 and byte-for-byte registry equality when revoking with the old
passphrase. AT5 uses the new passphrase to revoke and re-pair, using relative
and absolute spellings of the same fixture directory.

The example's `--test-signer` flag defaults to generation 0;
`--test-generation N` selects the fixture passphrase for generation N, and
rotation creates the key for generation N+1. Fixture passphrases use the
canonical directory path. The self-check does not validate Terminal input
or owner presence.
