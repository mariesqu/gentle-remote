#!/usr/bin/env bash
# Render the four fingerprint-prompt sheets (prompt and recognised, for send and approve) as PNGs.
# Android blacks out BiometricPrompt in screen recordings, so the video shows these drawn frames instead.
# Needs macOS `qlmanage` (SVG to PNG). Output goes to video/out/ (git-ignored).
#
# Environment (the two lines of text shown under the title; edit to match your recording):
#   SEND_SUBTITLE     default "Please call the read tool directly…"
#   APPROVE_SUBTITLE  default "read /etc/zshrc" (the file the default ASK in demo-flow.yaml requests)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${OUT:-$HERE/out}"
SEND_SUBTITLE="${SEND_SUBTITLE:-Please call the read tool directly…}"
APPROVE_SUBTITLE="${APPROVE_SUBTITLE:-read /etc/zshrc}"
mkdir -p "$OUT"

render() { # name title subtitle ring status statusColor check
  sed -e "s|__TITLE__|$2|" -e "s|__SUBTITLE__|$3|" -e "s|__RING__|$4|g" -e "s|__STATUS__|$5|" \
      -e "s|__STATUS_COLOR__|$6|" -e "s|__CHECK__|$7|" "$HERE/sheet-template.svg" > "$OUT/$1.svg"
  qlmanage -t -s 1080 -o "$OUT" "$OUT/$1.svg" >/dev/null 2>&1
  mv "$OUT/$1.svg.png" "$OUT/$1.png"
}
CHECK='<circle cx="110" cy="110" r="52" fill="#B4E7C7" stroke="none"/><path d="M 86 110 L 104 128 L 136 94" stroke="#1B1520" stroke-width="12"/>'
render send-prompt "Send to your Mac?" "$SEND_SUBTITLE" "#F095C8" "Touch the fingerprint sensor" "#C9B6C2" ""
render send-ok "Send to your Mac?" "$SEND_SUBTITLE" "#B4E7C7" "Fingerprint recognised" "#B4E7C7" "$CHECK"
render approve-prompt "Approve on your Mac?" "$APPROVE_SUBTITLE" "#F095C8" "Touch the fingerprint sensor" "#C9B6C2" ""
render approve-ok "Approve on your Mac?" "$APPROVE_SUBTITLE" "#B4E7C7" "Fingerprint recognised" "#B4E7C7" "$CHECK"
ls -la "$OUT"/*.png
