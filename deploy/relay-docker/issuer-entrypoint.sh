#!/bin/sh
set -eu
umask 077
key=${GENTLE_REMOTE_ISSUER_KEY_FILE:?}
case "${1:-serve}" in
    serve)
        [ "$#" -le 1 ] || { echo 'serve takes no arguments; its bind is fixed by Compose' >&2; exit 1; }
        if [ ! -e "$key" ]; then
            # Keep the key and the keygen output inside the container.
            gentle-remote-issuer keygen --issuer "${ISSUER_ORIGIN:?}" >/dev/null
        fi
        jq -e --arg origin "$ISSUER_ORIGIN" '.issuer == $origin' "$key" >/dev/null
        exec gentle-remote-issuer serve --bind 0.0.0.0:18081
        ;;
    thumbprints)
        [ "$#" -eq 1 ] || { echo 'thumbprints takes no arguments' >&2; exit 1; }
        # Output only public IDs of currently published keys, never the private file.
        exec jq -er --argjson now "$(date +%s)" '
            [.keys[] | select(.retire_after == null or .retire_after > $now) | .kid]
            | sort | join("\n") | select(length > 0)
        ' "$key"
        ;;
    *) exec gentle-remote-issuer "$@" ;;
esac
