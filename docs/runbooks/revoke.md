# Remove a paired phone

`gentle-remote revoke` removes one paired phone from the signed device registry. It needs the registry passphrase, typed at this terminal, and Linux or macOS. Listing needs neither.

## List

```sh
gentle-remote revoke --registry-file '<approved-device-registry>' --list
```

One line per phone: `<fingerprint>  <TEE|StrongBox>  <label> (unverified label)`. The fingerprint is the approval-key fingerprint in 16 groups of four hex characters, the same one `pair` showed. The label is self-chosen by the phone and sanitized, so it is not proof of identity. The registry does not record when a phone was added, so there is no such column.

## Revoke

```sh
gentle-remote revoke \
  --registry-file '<approved-device-registry>' \
  --signer-file '<registry-signer-file>' \
  '<selector>'
```

The selector is either a fingerprint prefix of at least 8 hex characters (spaces and case ignored) or an exact label.

- No phone matches: refused, nothing changes.
- More than one matches (for example two phones with the same label, or a prefix they share): refused, and the candidates are listed. Run again with a longer fingerprint prefix. A label that several phones share always needs a fingerprint.

The command then asks `Revoke <label> (unverified label)? Approval key: <fingerprint> (<level>). Type yes to confirm:`. Type exactly `yes` and Enter; anything else cancels. It then asks for the signing passphrase (not echoed) and commits one signed registry change that removes that phone. Success prints:

```text
Committed registry head: <counter> <digest-prefix>
Revoked. A running serve closes its connection and the relay credential within a few seconds; otherwise the next serve start revokes the relay credential.
```

Ctrl-C, SIGTERM or SIGHUP at either prompt changes nothing. A wrong passphrase, or a registry that changed while you were answering (`registry changed since the phones were listed; re-run revoke`), also changes nothing: re-run the command.

An error that starts `revocation committed` or `revocation possibly committed` also exits non-zero, but the phone may already be gone: the reload failed, the head moved after the commit, the directory sync failed or the result could not be printed. Do not re-run blindly. Run `--list` and check whether the phone is still listed; if it is gone, you are done, and if the registry itself no longer verifies, restore it from backup rather than editing it.

The label in the prompt and in `--list` is the sanitized form: a selector label must match what you see there, exactly.

Removing the last phone is allowed. The command first prints `No phones will be paired after this.`

## What a running serve does

`revoke` only changes the registry. It never touches the relay or the file `<registry>.relay-devices` beside it. [`serve`](serve.md) re-checks the registry every couple of seconds. When the phone is gone it closes that phone's live connection (`Phone disconnected`), refuses its next attempt, and revokes the phone's relay reconnect credential (`Relay credential revoked for a removed phone`), then drops its entry from the list. If `serve` is not running, the next `serve` start revokes the credential. Until then the phone still cannot connect: the registry no longer lists it.

## Remove a duplicate pairing

Pairing the same phone twice leaves two entries with different fingerprints (and usually the same label). The list does not show which entry is older. If you kept the approval-key fingerprint `pair` printed for the pairing you want to keep, revoke every other entry by its fingerprint prefix, copied from the list. If you can't tell them apart, revoke every entry for that phone and pair it again: the new pairing gives it fresh keys and a new reconnect credential. Confirm the fingerprint in each prompt before typing `yes`, then run `--list` again to check what remains.
