#!/usr/bin/env bash
# Side-by-side cut of a take: the phone on the left, the Mac's Gentle Shell window on the right.
#
# Needs, in video/out/ (git-ignored): base3.mp4 (phone recording, constant 30 fps) and mac3.mp4 (Mac
# window, title bar cropped, constant 30 fps), both made from record-take.sh output, plus the four sheet
# PNGs from make-sheets.sh. Both recordings start together, so phone time t equals Mac time t.
#
# NOTE: every time below fits ONE recorded take (the one the demo was first cut from). For a new
# recording, re-time each `still`, `phone_only`, `sheet` and `both` line by scrubbing the two files.
# Writes out/gentle-remote-demo-split.mp4.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${OUT:-$HERE/out}"
cd "$OUT"
ENC="-c:v libx264 -preset slow -crf 18 -pix_fmt yuv420p -r 30 -an"
LAYOUT="color=c=0x060407:s=1920x1080:r=30[bg];[p]scale=-2:1000[ps];[m]scale=1300:-2[ms];[bg][ps]overlay=70:40:shortest=1[a];[a][ms]overlay=590:(H-h)/2:shortest=1,format=yuv420p"
n=0; : > split-list.txt
emit() { n=$((n+1)); out=$(printf "ss%02d.mp4" $n); echo "file '$out'" >> split-list.txt; }
still() { ffmpeg -v error -y -ss "$2" -i "$1" -frames:v 1 "$3"; }
# Phone moving, Mac frozen on a still (the Mac is idle during these parts).
phone_only() { # from to speed macstill.png
  emit
  ffmpeg -v error -y -ss "$1" -to "$2" -i base3.mp4 -loop 1 -i "$4" \
    -filter_complex "[0:v]setpts=(PTS-STARTPTS)/$3,fps=30[p];[1:v]fps=30[m];$LAYOUT" $ENC "$out"
}
# Both moving, in sync.
both() { # from to speed
  emit
  ffmpeg -v error -y -ss "$1" -to "$2" -i base3.mp4 -ss "$1" -to "$2" -i mac3.mp4 \
    -filter_complex "[0:v]setpts=(PTS-STARTPTS)/$3,fps=30[p];[1:v]setpts=(PTS-STARTPTS)/$3,fps=30[m];$LAYOUT" $ENC "$out"
}
# The fingerprint sheet over a dimmed phone still, the Mac frozen.
sheet() { # phonestill.png sheet.png seconds brightness macstill.png
  emit
  ffmpeg -v error -y -loop 1 -t "$3" -i "$1" -i "$2" -loop 1 -t "$3" -i "$5" \
    -filter_complex "[0:v]eq=brightness=$4:saturation=0.85[d];[d][1:v]overlay=0:H-h,fps=30[p];[2:v]fps=30[m];$LAYOUT" $ENC "$out"
}
still mac3.mp4 8 mac-idle.png
still mac3.mp4 80 mac-typing.png
still mac3.mp4 90.3 mac-fp1.png
still mac3.mp4 98.6 mac-fp2.png
still base3.mp4 90.0 ph-fp1.png
still base3.mp4 98.0 ph-fp2.png
phone_only 2.0 4.0 1 mac-idle.png          # Inbox
phone_only 16.6 21.4 1.3 mac-idle.png      # Bots preview (the tab switches at 17.0)
phone_only 55.0 64.5 2.5 mac-idle.png      # back, open the session with its history
phone_only 64.5 90.2 6 mac-typing.png      # typing the request
sheet ph-fp1.png send-prompt.png 1.4 -0.22 mac-fp1.png
sheet ph-fp1.png send-ok.png 0.6 -0.22 mac-fp1.png
both 93.0 96.0 1.3                         # the request lands in Gentle Shell, read starts
both 96.0 98.85 1.1                        # approval on the phone, permission prompt on the Mac
sheet ph-fp2.png approve-prompt.png 1.1 -0.05 mac-fp2.png
sheet ph-fp2.png approve-ok.png 0.6 -0.05 mac-fp2.png
both 99.7 103.5 1.5                        # Mac prompt closes by itself, read runs, answer
both 103.5 108.0 1                         # hold on the answer on both screens
ffmpeg -v error -y -f concat -safe 0 -i split-list.txt $ENC gentle-remote-demo-split.mp4
ffprobe -v error -show_entries format=duration -of csv=p=0 gentle-remote-demo-split.mp4
ls -la gentle-remote-demo-split.mp4
