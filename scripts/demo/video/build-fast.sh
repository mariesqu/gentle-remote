#!/usr/bin/env bash
# A faster cut of the demo (about 30 s) with a Bots tab shot.
#
# Needs, in video/out/ (git-ignored): base.mp4 (from build-video.sh), bots.mp4 (a short recording of
# the app's Bots tab you make yourself), before1.png and before2.png (from build-video.sh) and the four
# sheet PNGs (from make-sheets.sh).
#
# NOTE: every segment time below fits ONE recorded take (the one the demo was first cut from).
# For a new recording, re-time each `seg` line (source, from, to, speed) by scrubbing base.mp4.
# Writes out/gentle-remote-demo-fast.mp4.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${OUT:-$HERE/out}"
cd "$OUT"
ENC="-c:v libx264 -preset slow -crf 18 -pix_fmt yuv420p -r 30 -an"
n=0; : > fast-list.txt
seg() { # src from to speed
  n=$((n+1)); out=$(printf "fs%02d.mp4" $n)
  ffmpeg -v error -y -ss "$2" -to "$3" -i "$1" -vf "setpts=(PTS-STARTPTS)/$4,fps=30" $ENC "$out"
  echo "file '$out'" >> fast-list.txt
}
sheet() { # base.png sheet.png seconds brightness
  n=$((n+1)); out=$(printf "fs%02d.mp4" $n)
  ffmpeg -v error -y -loop 1 -t "$3" -i "$1" -i "$2" \
    -filter_complex "[0:v]eq=brightness=$4:saturation=0.85[b];[b][1:v]overlay=0:H-h,format=yuv420p" $ENC "$out"
  echo "file '$out'" >> fast-list.txt
}
seg base.mp4 0.0 1.8 1          # Inbox
seg bots.mp4 1.6 6.0 1.3        # Bots tab (preview cards)
seg base.mp4 12.3 20.0 2.2      # open the session: history
seg base.mp4 20.0 43.25 6       # typing the request
sheet before1.png send-prompt.png 1.4 -0.22
sheet before1.png send-ok.png 0.6 -0.22
seg base.mp4 46.85 50.2 2       # sending, Mac working
seg base.mp4 50.2 55.15 1.4     # the approval sheet
sheet before2.png approve-prompt.png 1.1 -0.05
sheet before2.png approve-ok.png 0.6 -0.05
seg base.mp4 56.65 62.0 2       # tool runs, answer arrives
seg base.mp4 62.0 66.5 1        # hold on the answer
ffmpeg -v error -y -f concat -safe 0 -i fast-list.txt $ENC gentle-remote-demo-fast.mp4
ffprobe -v error -show_entries format=duration -of csv=p=0 gentle-remote-demo-fast.mp4
ls -la gentle-remote-demo-fast.mp4
