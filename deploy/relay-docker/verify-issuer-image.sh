#!/usr/bin/env bash
# Real-image check (needs Docker): build the issuer image from a copy of the
# Git-visible tree made with umask 077, then confirm, as the image's default
# user, that the entrypoint and the issuer binary are executable.
set -euo pipefail
repo=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
work=$(mktemp -d)
tag="gentle-relay-issuer-modecheck:$$"
cleanup() { docker image rm -f "$tag" >/dev/null 2>&1 || true; rm -rf -- "$work"; }
trap cleanup EXIT
(umask 077 && git -C "$repo" archive --format=tar HEAD | tar -x -C "$work")
[[ $(stat -c %a "$work/deploy/relay-docker/issuer-entrypoint.sh") == 600 ]] ||
    { echo "FAIL: copy did not get restrictive modes" >&2; exit 1; }
docker build -q -f "$work/deploy/relay-docker/issuer.Dockerfile" -t "$tag" "$work" >/dev/null
docker run --rm --entrypoint /bin/sh "$tag" -c \
    'test -x /usr/local/bin/issuer-entrypoint.sh && test -x /usr/local/bin/gentle-remote-issuer && test -r /usr/local/bin/issuer-entrypoint.sh && id -u'
# The owner administers enrolments with these subcommands inside the container.
for sub in enrol revoke list prune; do
    docker run --rm --entrypoint /usr/local/bin/gentle-remote-issuer "$tag" --key-file /nonexistent "$sub" --help >/dev/null ||
        { echo "FAIL: issuer image lacks the $sub subcommand" >&2; exit 1; }
done
echo "PASS: issuer image is executable by its default user from a umask 077 checkout"
