#!/usr/bin/env bash
# Run on the dedicated Ubuntu VPS only, except for the read-only --check.
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
pin=8e2fc8760f659832fbe5e1d948526348839034f4
node=24.22.2
pnpm=12.18.0
base=/opt/gentle-relay
etc=/etc/gentle-relay
keys=/var/lib/gentle-relay-issuer/key.json
units=(gentle-relay-issuer.service gentle-orca-relay.service caddy.service)
templates=(gentle-relay-issuer.service gentle-orca-relay.service relay.env.in Caddyfile.in)

die() { echo "$*" >&2; exit 1; }
usage() { die "Usage: bash install.sh --check | --rollback | <domain> <linux-issuer-binary>"; }
stop() { systemctl stop "${units[@]}"; }

finish_install() {
    local status=$1
    if [[ -n ${stage:-} ]]; then rm -rf -- "$stage"; fi
    if [[ ${caddy_masked:-0} == 1 ]]; then
        systemctl disable caddy.service || true
        systemctl unmask --runtime caddy.service || true
    fi
    if (( status != 0 )); then
        if [[ ${switching:-0} == 1 ]]; then
            echo 'Switch started but did not complete. Follow the rollback section.' >&2
        else
            echo 'Stopped before switch. Do not roll back; check the current release and correct the error.' >&2
        fi
    fi
}

activate() {
    local release=$1 unit config=$1/Caddyfile secured=
    ln -sfnT "$release" "$base/current"
    for unit in "${units[@]:0:2}"; do
        install -m 0644 "$release/$unit" "/etc/systemd/system/$unit"
    done
    if ! grep -Eq '^[[:space:]]*admin off$' "$config"; then
        # Legacy bundles had no global options. Never re-enable their admin listener.
        secured=$(mktemp "$base/.caddy.XXXXXXXX")
        { echo '{'; echo '    admin off'; echo '}'; cat "$config"; } > "$secured"
        config=$secured
    fi
    install -m 0644 "$config" /etc/caddy/Caddyfile
    if [[ -n $secured ]]; then unlink "$secured"; fi
    if [[ ${caddy_masked:-0} == 1 ]]; then
        systemctl unmask --runtime caddy.service
        caddy_masked=0
    fi
    systemctl daemon-reload
    systemctl enable --now "${units[@]:0:2}"
    systemctl enable caddy.service
    systemctl restart caddy.service
}

health() {
    local origin
    origin=$(cat "$etc/origin")
    curl -qfsS --max-time 8 --retry 6 --retry-all-errors --retry-max-time 60 "$origin/health" |
        jq -e '.ok == true' >/dev/null
    curl -qfsS --max-time 8 --retry 3 --retry-all-errors "$origin/ready" |
        jq -e '.ok == true and .degraded != true' >/dev/null
    curl -qfsS --max-time 8 "$origin/jwks.json" |
        jq -e '.keys | length > 0 and all(.[]; .kty == "EC" and .crv == "P-256" and (has("d") | not))' >/dev/null
    echo "PASS: $origin/health, /ready and public ES256 JWKS. Confirm from outside the VPS."
}

# Sourcing defines functions only, so the regression test can supply temp state and shims.
rollback_release() {
    local previous unit
    if [[ -e "$base/previous" || -L "$base/previous" ]]; then
        if [[ -L "$base/previous" ]]; then
            previous=$(readlink -e "$base/previous") # Legacy marker from the initial installer.
        else
            IFS= read -r previous < "$base/previous"
        fi
        [[ -d "$previous" ]] || die 'Previous release is missing.'
        stop
        activate "$previous"
        health
    else
        for unit in "${units[@]}"; do
            if systemctl cat "$unit" >/dev/null 2>&1; then systemctl disable --now "$unit"; fi
        done
        if [[ -L "$base/current" ]]; then unlink "$base/current"; fi
        echo "No previous release: services disabled, firewall and data retained."
    fi
}

package_release() (
    local built=$stage/release artifact unit
    bundle=$(mktemp -d "$base/.release.XXXXXXXX")
    trap 'rm -rf -- "$bundle"' EXIT
    chown root:root "$stage"
    chmod 0700 "$stage"
    [[ -d "$built" && ! -L "$built" ]] || die 'Invalid build output directory.'
    chown root:root "$built"
    chmod 0700 "$built"
    for artifact in node orca; do
        [[ -d "$built/$artifact" && ! -L "$built/$artifact" ]] || die "Invalid $artifact build output."
        mv -T "$built/$artifact" "$bundle/$artifact"
    done
    chown -hR root:root "$bundle"
    chmod -R a+rX,go-w "$bundle"
    install -m 0755 "$issuer" "$bundle/gentle-remote-issuer"
    for unit in "${units[@]:0:2}"; do install -m 0644 "$here/$unit" "$bundle/$unit"; done
    sed "s/@RELAY_HOST@/$host/g" "$here/Caddyfile.in" > "$bundle/Caddyfile"
    sed "s/@RELAY_HOST@/$host/g" "$here/relay.env.in" > "$bundle/relay.env"
    caddy validate --adapter caddyfile --config "$bundle/Caddyfile" ||
        die 'Candidate Caddy config rejected before switch. Do not roll back.'
    mv -T "$bundle" "$release"
)

switch_release() {
    local current marker
    current=$(readlink -e "$base/current" || true)
    if [[ -n "$current" && $current != "$release" ]]; then
        marker=$(mktemp "$base/.previous.XXXXXXXX")
        echo "$current" > "$marker"
        mv -Tf "$marker" "$base/previous"
        switching=1
        stop
    fi
    switching=1
    activate "$release"
    health
}

[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0

if [[ ${1:-} == --check && $# == 1 ]]; then
    for template in "${templates[@]}"; do [[ -s "$here/$template" ]] || die "Missing $template"; done
    echo "PASS: templates present; Orca $pin, Node $node, pnpm $pnpm (no changes made)."
    exit 0
fi
[[ $# == 2 && $1 != -* || $# == 1 && $1 == --rollback ]] || usage
[[ $EUID == 0 ]] || die "Run on the VPS with sudo."
# shellcheck disable=SC1091
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || die "Requires Ubuntu 24.04 LTS."
exec 9>/run/lock/gentle-relay.lock
flock -n 9 || die "Another relay install or rollback is running."

if [[ $1 == --rollback ]]; then
    rollback_release
    exit 0
fi

trap 'finish_install "$?"' EXIT
host=relay.$1
label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
[[ ${#host} -le 253 && $1 =~ ^$label(\.$label)+$ ]] || die "Use a lowercase DNS domain without a scheme or trailing dot."
origin=https://$host
issuer=$(realpath -- "$2")
[[ -f $issuer && -s $issuer ]] || die "Missing Linux issuer binary."
case "$(uname -m)" in
    x86_64) arch=x64 ;;
    aarch64) arch=arm64 ;;
    *) die "Only x86_64 and aarch64 are supported." ;;
esac
if [[ -e "$etc/origin" && $(cat "$etc/origin") != "$origin" ]]; then
    die "Refusing to change the canonical origin of an existing installation."
fi

# The owner has verified SSH on TCP 22 and that this dedicated host has no other allow rules.
apt-get update
apt-get install -y ca-certificates curl git iproute2 jq openssl ufw xz-utils
grep -qx 'IPV6=yes' /etc/default/ufw || die "Enable IPv6 filtering in /etc/default/ufw before deployment."
LC_ALL=C ufw show added | while IFS= read -r rule; do
    case "$rule" in
        ''|'Added user rules (see '*) ;;
        'ufw allow 22/tcp'|'ufw allow 80/tcp'|'ufw allow 443/tcp') ;;
        *) die "Unexpected UFW configuration; stop and verify the dedicated VPS." ;;
    esac
done
# Deny-by-default inbound before any third-party build code runs.
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable
for account in gentle-orca-relay gentle-relay-issuer gentle-relay-build; do
    if ! id "$account" >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
    fi
done
install -d -m 0755 "$base/releases"
install -d -m 0700 "$etc"
install -d -m 0700 -o gentle-relay-issuer -g gentle-relay-issuer "$(dirname "$keys")"

inputs=("$issuer" "$here/install.sh")
for template in "${templates[@]}"; do inputs+=("$here/$template"); done
release_id=$({ sha256sum -- "${inputs[@]}" | cut -c1-64; echo "$origin"; } | sha256sum | cut -c1-64)
release=$base/releases/$release_id
if [[ ! -d "$release" ]]; then
    stage=$(mktemp -d "$base/.build.XXXXXXXX")
    admin_listener=$(ss -H -ltn 'sport = :2019')
    [[ -z $admin_listener ]] || die 'A listener on TCP 2019 must be disabled before running the build.'
    chown gentle-relay-build:gentle-relay-build "$stage"
    # Fetch and build as an unprivileged account, never as root or a runtime user.
    runuser -u gentle-relay-build -- env HOME="$stage" bash -ceu '
        pin=$1 node=$2 pnpm=$3 arch=$4
        cd "$HOME"
        mkdir -p release/node
        tarball=node-v$node-linux-$arch.tar.xz
        url=https://nodejs.org/dist/v$node
        curl -qfsS --max-time 180 -O "$url/$tarball"
        curl -qfsS --max-time 30 -O "$url/SHASUMS256.txt"
        grep "  $tarball\$" SHASUMS256.txt | sha256sum -c -
        tar -xJf "$tarball" -C release/node --strip-components=1
        export PATH="$HOME/release/node/bin:$HOME/pnpm/node_modules/.bin:/usr/bin:/bin"
        [[ $(node --version) == "v$node" ]]
        npm install --prefix "$HOME/pnpm" --ignore-scripts --no-audit --no-fund "pnpm@$pnpm"
        [[ $(pnpm --version) == "$pnpm" ]]
        git init -q release/orca
        git -C release/orca fetch --depth=1 https://github.com/stablyai/orca.git "$pin"
        git -C release/orca -c advice.detachedHead=false checkout --detach FETCH_HEAD
        [[ $(git -C release/orca rev-parse HEAD) == "$pin" ]]
        cd release/orca/cloud
        pnpm --filter @orca-cloud/relay... install --frozen-lockfile --ignore-scripts --prod=false
        pnpm --filter @orca-cloud/postgres-schema build
        pnpm --filter @orca-cloud/relay-contract build
        pnpm --filter @orca-cloud/relay build
        git diff --exit-code HEAD --
    ' _ "$pin" "$node" "$pnpm" "$arch"
    if ! command -v caddy >/dev/null; then
        # Prevent the package from starting a stock Caddyfile with admin enabled.
        systemctl mask --runtime caddy.service
        caddy_masked=1
        apt-get install -y caddy
    fi
    package_release
fi

[[ -e "$etc/origin" ]] || echo "$origin" > "$etc/origin"
if [[ ! -e "$keys" ]]; then
    runuser -u gentle-relay-issuer -- "$release/gentle-remote-issuer" --key-file "$keys" keygen --issuer "$origin" >/dev/null
fi
if [[ ! -s "$etc/assignment.env" ]]; then
    assignment=$(openssl rand -hex 32)
    echo "ORCA_RELAY_ASSIGNMENT_SIGNING_KEY=$assignment" > "$etc/assignment.env"
    unset assignment
fi

switch_release
