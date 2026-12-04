#!/usr/bin/env bash
# Reproduces the spike workspace: copies the pinned relay sources (unmodified) to work/cloud, installs, builds the two libs.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; U="$HERE/../.upstream/orca/cloud"
mkdir -p "$HERE/work/cloud/apps" "$HERE/work/cloud/packages"
cp -R "$U/apps/relay" "$HERE/work/cloud/apps/"
cp -R "$U/packages/relay-contract" "$U/packages/postgres-schema" "$HERE/work/cloud/packages/"
cp "$U/tsconfig.base.json" "$HERE/work/cloud/"
cat > "$HERE/work/cloud/package.json" <<'J'
{"name":"orca-cloud-spike","private":true,"type":"module","engines":{"node":">=24 <27"},"devDependencies":{"@types/node":"^24.19.2","tsx":"^4.23.15","typescript":"^7.0.2"}}
J
printf 'packages:\n  - apps/*\n  - packages/*\nengineStrict: false\n' > "$HERE/work/cloud/pnpm-workspace.yaml"
# esbuild's postinstall is skipped (pnpm exits non-zero on ignored builds; upstream sets esbuild: false too) - tolerated.
(cd "$HERE/work/cloud" && pnpm install || true)
(cd "$HERE/work/cloud/packages/relay-contract" && ../../node_modules/.bin/tsc -p tsconfig.build.json)
(cd "$HERE/work/cloud/packages/postgres-schema" && ../../node_modules/.bin/tsc -p tsconfig.build.json)
(cd "$HERE" && pnpm install --ignore-workspace)
diff -r -x node_modules -x dist "$U/apps/relay" "$HERE/work/cloud/apps/relay" && echo "relay source identical to pin"
node "$HERE/src/issuer.mjs" keygen
