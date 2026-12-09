#!/usr/bin/env bash
# Runs the relay integration suite against the deploy bundle (deploy/relay-docker): the unmodified
# pinned Orca relay image plus our production issuer image, started by the bundle's own compose.yaml
# on loopback with a test-only overlay (no Traefik, no TLS, no real hostname). Restart and key
# rotation go through `docker compose`. Everything is torn down on exit (trap).
#
# Usage: bash crates/relay-it/scripts/run-compose.sh [extra cargo test args after --]
# Needs: docker with the compose v2 plugin, openssl, curl, cargo. Needs network for the image build
# (the relay image fetches the pinned Orca commit from GitHub, the issuer image pulls crates).
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
bundle="$repo/deploy/relay-docker"

# ---- helper subcommands: the suite runs these through RELAY_IT_*_CMD (sh -c) ----
if [[ "${1:-}" == __* ]]; then
    : "${RELAY_IT_ENV_FILE:?internal: run through run-compose.sh}"
    compose() {
        docker compose --env-file "$RELAY_IT_ENV_FILE" \
            -f "$bundle/compose.yaml" -f "$here/../compose/override.yaml" "$@"
    }
    case "$1" in
        __token) # RELAY_IT_{SUB,PROF,HOST_ID,TTL} come from the suite
            exec docker compose --env-file "$RELAY_IT_ENV_FILE" -f "$bundle/compose.yaml" \
                -f "$here/../compose/override.yaml" exec -T issuer gentle-remote-issuer mint \
                --sub "$RELAY_IT_SUB" --prof "$RELAY_IT_PROF" \
                "--host-id=$RELAY_IT_HOST_ID" --ttl "$RELAY_IT_TTL" ;; # '=': ids can start with '-'
        __rotate)
            compose exec -T issuer gentle-remote-issuer rotate \
                --activate-delay-secs "$RELAY_IT_ACTIVATE_DELAY" ;;
        __restart) # SIGKILL like the native restart test, same data volume, back once healthy
            compose kill relay >&2
            compose up -d --wait relay >&2 ;;
        __logs)
            compose logs --no-color --no-log-prefix relay ;;
        __key)
            compose exec -T issuer cat /var/lib/gentle-relay-issuer/key.json ;;
        *) echo "unknown helper $1" >&2; exit 2 ;;
    esac
    exit
fi

for tool in docker openssl curl; do
    command -v "$tool" >/dev/null || { echo "run-compose: $tool is not on PATH" >&2; exit 1; }
done
if ! docker compose version >/dev/null 2>&1; then
    echo "run-compose: 'docker compose' (the compose v2 plugin) is not available" >&2
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    echo "run-compose: the docker daemon is not reachable (colima start?)" >&2
    exit 1
fi
# The issuer Dockerfile uses COPY --chmod, which needs BuildKit, and the docker client reaches
# BuildKit only through the buildx plugin (the classic builder rejects --chmod).
if ! docker buildx version >/dev/null 2>&1; then
    echo "run-compose: the docker buildx plugin is required to build the bundle's issuer image (COPY --chmod needs BuildKit); install it (e.g. brew install docker-buildx and link it into ~/.docker/cli-plugins)" >&2
    exit 1
fi
if ! command -v cargo >/dev/null && [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
fi

free_port() {
    local p
    for _ in $(seq 1 200); do
        p=$((20000 + RANDOM % 20000))
        if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
            echo "$p"
            return
        fi
    done
    echo "run-compose: no free loopback port found" >&2
    return 1
}

state=$(mktemp -d "${TMPDIR:-/tmp}/relay-it-compose.XXXXXX")
chmod 700 "$state"
umask 077
public_port=$(free_port)
direct_port=$(free_port)
while [[ "$direct_port" == "$public_port" ]]; do direct_port=$(free_port); done

env_file="$state/relay-settings"
cp "$here/../compose/relay-settings.test" "$env_file"
{
    echo "ORCA_RELAY_ASSIGNMENT_SIGNING_KEY=$(openssl rand -hex 32)"
    echo "ISSUER_BUILD_CONTEXT=$repo"
    echo "RELAY_IT_PUBLIC_PORT=$public_port"
    echo "RELAY_IT_DIRECT_PORT=$direct_port"
} >>"$env_file"
chmod 600 "$env_file"
export RELAY_IT_ENV_FILE="$env_file"

compose() {
    docker compose --env-file "$env_file" -f "$bundle/compose.yaml" \
        -f "$here/../compose/override.yaml" "$@"
}

network=$(sed -n 's/^TRAEFIK_NETWORK=//p' "$env_file")
created_network=0
# Set only right before THIS invocation starts the stack: a refusal (the project already has
# containers from another run) must never tear that run down.
started=0
cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if [[ $started == 1 ]]; then
        echo "run-compose: tearing down" >&2
        compose down --volumes --remove-orphans >&2 || echo "run-compose: compose down failed; check 'docker ps -a' for project gentle-relay-it" >&2
    fi
    if [[ $created_network == 1 ]]; then
        docker network rm "$network" >/dev/null 2>&1 || echo "run-compose: could not remove network $network" >&2
    fi
    rm -rf "$state"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# By the project label, not `compose ps`: that one only sees stacks started from this checkout.
if [[ -n "$(docker ps --all --quiet --filter label=com.docker.compose.project=gentle-relay-it)" ]]; then
    echo "run-compose: project gentle-relay-it already has containers; remove them first" >&2
    exit 1
fi
if ! docker network inspect "$network" >/dev/null 2>&1; then
    docker network create "$network" >/dev/null
    created_network=1
fi

echo "run-compose: building and starting the bundle (public 127.0.0.1:$public_port, relay published on 127.0.0.1:$direct_port)" >&2
started=1
compose up --detach --build --wait >&2
curl -fsS --max-time 5 "http://127.0.0.1:$direct_port/ready" >/dev/null

# The issuer key file, copied out (mode 0600) only for the wrong-purpose test, which must sign
# with a published key. Never leaves $state, removed on exit.
bash "$0" __key >"$state/issuer-key.json"
chmod 600 "$state/issuer-key.json"

self=$(printf '%q' "$here/run-compose.sh")
export RELAY_IT_TARGET=compose
export RELAY_IT_ORIGIN="http://127.0.0.1:$public_port"
export RELAY_IT_TOKEN_CMD="bash $self __token"
export RELAY_IT_RESTART_CMD="bash $self __restart"
export RELAY_IT_ROTATE_CMD="bash $self __rotate"
export RELAY_IT_RELAY_LOG_CMD="bash $self __logs"
export RELAY_IT_ISSUER_KEY_FILE="$state/issuer-key.json"
# The suite re-copies the key file on every use: the rotation test changes the active key.
export RELAY_IT_KEY_CMD="bash $self __key"
export RELAY_IT_PROXY_BIND="127.0.0.1:$public_port"
export RELAY_IT_PROXY_UPSTREAM="127.0.0.1:$direct_port"
export RELAY_IT_SKIP_LOG="$state/skipped.log"
: >"$RELAY_IT_SKIP_LOG"

cd "$repo"
rc=0
# One relay and one issuer shared by every test: they must not run in parallel (the restart test
# kills the relay, the rotation test changes the key).
cargo test --locked -p gentle-remote-relay-it -- --ignored --test-threads=1 --nocapture "$@" || rc=$?
echo "run-compose: skipped tests/assertions:" >&2
if [[ -s "$RELAY_IT_SKIP_LOG" ]]; then cat "$RELAY_IT_SKIP_LOG" >&2; else echo "  none" >&2; fi
exit "$rc"
