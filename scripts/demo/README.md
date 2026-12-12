# Demo scripts

Scripts to record the Gentle Remote demo: a paired Android phone opens a live Gentle Shell session, sends a signed reply, and approves a tool-permission prompt, each with a fingerprint, while the Mac's Gentle Shell window shows the result.

## What it shows
1. The phone's Inbox and the Bots preview.
2. Opening a live session and typing a request.
3. Fingerprint 1, "Send to your Mac?": the reply is signed on the phone and lands in Gentle Shell.
4. Gentle Shell asks for a tool permission; the phone shows "Approve on your Mac?".
5. Fingerprint 2: the signed approval resolves the prompt on the Mac, the tool runs and the answer comes back to the phone.

## Prerequisites
- A host set up and a phone paired: see [pair](../../docs/runbooks/pair.md).
- `gentle-remote serve --allow-phone-input` running, with `--agent-dir` set ([Phone approvals and replies](../../docs/runbooks/serve.md#phone-approvals-and-replies)).
- Gentle Shell with the remote decision hook applied ([integrations/gentle-shell](../../integrations/gentle-shell/README.md)); phone approvals do not work without it.
- The Gentle Mobile app installed on the phone, open on the Inbox, with the USB debugging authorised.
- [Maestro](https://maestro.mobile.dev/), `adb`, and for the video steps `ffmpeg`, `ffprobe` and `bc`. Making the fingerprint sheets uses macOS `qlmanage`; recording the Mac window uses `screencapture`. Maestro needs a JDK (`JAVA_HOME`).

## Environment
| Variable | Used by | Meaning |
|---|---|---|
| `GENTLE_SHELL_DIR` | `run-demo-gentle-shell.sh` | Patched Gentle Shell checkout (required). |
| `REPO` | `run-demo-gentle-shell.sh` | This repository; defaults to the checkout containing the script. |
| `GENTLE_REMOTE_REGISTRY_FILE`, `GENTLE_REMOTE_IDENTITY_FILE` | `run-demo-gentle-shell.sh` | Trust files, default `$HOME/.config/gentle-remote/approved-devices` and `host-identity`. They must be the files `serve` uses. |
| `MAESTRO` | `record-take.sh` | Maestro CLI, default `maestro` on `PATH`. |
| `ANDROID_SERIAL` | `record-take.sh` | Phone serial; optional, otherwise `adb -d` uses the only USB device. |
| `DEMO_FLOW`, `OUT`, `MAC_SECONDS`, `PHONE_SECONDS` | `record-take.sh` | Flow file, output directory (default `video/out/`), recording lengths. |
| `SESSION`, `ASK` | `demo-flow.yaml` (Maestro `-e`) | Session name shown in the Inbox, and the request typed into the reply box. |

## Steps
1. Start Gentle Shell: `GENTLE_SHELL_DIR=<patched checkout> bash scripts/demo/run-demo-gentle-shell.sh` and give the session the name the flow expects (default `gs-hook`; change it with `SESSION`).
2. Start `gentle-remote serve --allow-phone-input …` against the same registry and identity files.
3. Open the app on the Inbox. Place the Gentle Shell window and note its rectangle (x, y, width, height in points).
4. Record: `bash scripts/demo/record-take.sh <x> <y> <w> <h>`. It records the Mac window and the phone and runs `demo-flow.yaml`. You touch the fingerprint sensor twice; Maestro does the rest. Outputs: `video/out/mac3.mov`, `video/out/phone3.mp4`.
5. Edit (optional):
   - `bash scripts/demo/video/make-sheets.sh` draws the four fingerprint frames.
   - `video/build-video.sh <phone.mp4> <b1_start> <b1_end> <b2_start> <b2_end>` swaps the two black fingerprint segments for the drawn frames.
   - `video/build-fast.sh` and `video/build-split.sh` make a short cut and a phone-plus-Mac side-by-side cut. Run `make-sheets.sh` and `build-video.sh` first, then put these inputs in `video/out/` (convert recordings with ffmpeg to constant 30 fps):
     - `build-fast.sh`: `base.mp4` (phone take), `bots.mp4` (a separate short phone recording of the Bots tab), `before1.png` and `before2.png` (written by `build-video.sh`), and the four sheet PNGs from `make-sheets.sh`.
     - `build-split.sh`: `base3.mp4` (phone take), `mac3.mp4` (Mac window) and the four sheet PNGs.

The segment times inside `build-fast.sh` and `build-split.sh`, and the four times you pass to `build-video.sh`, fit one recorded take. Re-time them for every new recording.

## Why the fingerprint frames are drawn
Android marks the system BiometricPrompt as secure content, so screen recordings show it as black. The build scripts cut those seconds out and put a drawn frame ("Touch the fingerprint sensor", then "Fingerprint recognised") over a dimmed still of the screen. The drawn frames are an illustration of the real prompt, not a capture of it.

## Output is not committed
Everything the scripts produce goes under `scripts/demo/video/out/`, which is git-ignored, and `*.mp4` / `*.mov` under `scripts/demo` are ignored too. Recordings can contain your session content, hostnames and device details: review them before sharing.
