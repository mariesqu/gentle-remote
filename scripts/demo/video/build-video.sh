#!/usr/bin/env bash
# Build the demo video from the phone recording, replacing the two black (secure) fingerprint
# frames with the drawn fingerprint sheets from make-sheets.sh.
#
# Usage: build-video.sh <phone.mp4> <black1_start> <black1_end> <black2_start> <black2_end>
#   The four times (seconds) are where the phone recording goes black during the two fingerprint
#   prompts. Find them by scrubbing the recording; they are specific to one take, so re-time them
#   for every new recording.
# Works in video/out/ (git-ignored); run make-sheets.sh first. Needs ffmpeg, ffprobe and bc.
# Writes out/gentle-remote-demo.mp4.
set -euo pipefail
[[ $# -eq 5 ]] || { echo "usage: $0 <phone.mp4> <b1_start> <b1_end> <b2_start> <b2_end>" >&2; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${OUT:-$HERE/out}"
# Resolve the input before changing into the output directory, so a relative path still works.
IN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); B1S=$2; B1E=$3; B2S=$4; B2E=$5
[[ -f "$IN" ]] || { echo "no such recording: $1" >&2; exit 2; }
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd); cd "$OUT"
ENC="-c:v libx264 -preset slow -crf 18 -pix_fmt yuv420p -r 30"
ffmpeg -v error -y -i "$IN" -vf fps=30 $ENC -an base.mp4
still() { ffmpeg -v error -y -ss "$1" -i base.mp4 -frames:v 1 "$2"; }
still "$(echo "$B1S - 0.15" | bc)" before1.png
still "$(echo "$B2S - 0.9" | bc)" before2.png
sheet() { # base.png sheet.png seconds out.mp4 brightness : dim the screen, overlay the sheet at the bottom
  ffmpeg -v error -y -loop 1 -t "$3" -i "$1" -i "$2" \
    -filter_complex "[0:v]eq=brightness=$5:saturation=0.85[b];[b][1:v]overlay=0:H-h,format=yuv420p" $ENC "$4"
}
sheet before1.png send-prompt.png 2.3 s1a.mp4 -0.22
sheet before1.png send-ok.png 1.0 s1b.mp4 -0.22
# The approval sheet frame is already dimmed by its own scrim.
sheet before2.png approve-prompt.png 1.6 s2a.mp4 -0.05
sheet before2.png approve-ok.png 1.0 s2b.mp4 -0.05
cut() { ffmpeg -v error -y -ss "$1" -to "$2" -i base.mp4 $ENC "$3"; }
cut 0 "$B1S" p1.mp4
cut "$B1E" "$B2S" p2.mp4
END=$(ffprobe -v error -show_entries format=duration -of csv=p=0 base.mp4)
cut "$B2E" "$END" p3.mp4
printf "file '%s'\n" p1.mp4 s1a.mp4 s1b.mp4 p2.mp4 s2a.mp4 s2b.mp4 p3.mp4 > list.txt
ffmpeg -v error -y -f concat -safe 0 -i list.txt $ENC gentle-remote-demo.mp4
ffprobe -v error -show_entries format=duration -of csv=p=0 gentle-remote-demo.mp4
ls -la gentle-remote-demo.mp4
