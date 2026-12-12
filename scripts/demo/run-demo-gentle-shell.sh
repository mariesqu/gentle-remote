#!/usr/bin/env bash
# Start the patched Gentle Shell (see integrations/gentle-shell/) with the Gentle Remote bridge loaded
# for this session only, and the two trust files the bridge verifies phone approvals against.
#
# Environment:
#   GENTLE_SHELL_DIR  checkout of Gentle Shell with remote-decision-hook.patch applied (required)
#   REPO              this repository (default: two levels above this script)
#   GENTLE_REMOTE_REGISTRY_FILE  default: $HOME/.config/gentle-remote/approved-devices
#   GENTLE_REMOTE_IDENTITY_FILE  default: $HOME/.config/gentle-remote/host-identity
# Both files must be the same ones `gentle-remote serve` uses (--registry-file, --identity-file).
# Extra arguments are passed to Gentle Shell.
set -euo pipefail

: "${GENTLE_SHELL_DIR:?set GENTLE_SHELL_DIR to the patched Gentle Shell checkout}"
REPO="${REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"

cd "$GENTLE_SHELL_DIR"
export GENTLE_SHELL_NO_AUTO_SETUP=1 GENTLE_SHELL_SKIP_STARTUP_UPDATE=1
export GENTLE_REMOTE_REGISTRY_FILE="${GENTLE_REMOTE_REGISTRY_FILE:-$HOME/.config/gentle-remote/approved-devices}"
export GENTLE_REMOTE_IDENTITY_FILE="${GENTLE_REMOTE_IDENTITY_FILE:-$HOME/.config/gentle-remote/host-identity}"
exec node bin/gentle-shell.mjs -e "$REPO/packages/gentle-remote-bridge/src/extension.ts" "$@"
