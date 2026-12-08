#!/usr/bin/env bash
# Real, offline npm installation regression; no registry or marketplace access.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/pkg" "$work/app" "$work/cache"
printf '%s\n' '{"name":"audit65-fixture","version":"1.0.0","bin":{"audit65":"cli.js"}}' > "$work/pkg/package.json"
printf '#!/usr/bin/env node\r\nconsole.log("fixture");\r\n' > "$work/pkg/cli.js"
chmod 644 "$work/pkg/cli.js"
(cd "$work/pkg"; npm pack --offline --ignore-scripts --cache "$work/cache" --pack-destination "$work")
cd "$work/app"
printf '%s\n' '{"name":"audit65-app","version":"1.0.0","private":true}' > package.json
npm install --offline --ignore-scripts --no-audit --no-fund --cache "$work/cache" "$work/audit65-fixture-1.0.0.tgz"
npm ci --offline --ignore-scripts --no-audit --no-fund --cache "$work/cache"
printf '#!/usr/bin/env node\nconsole.log("fixture");\r\n' > "$work/expected"
cmp "$work/expected" node_modules/audit65-fixture/cli.js
[[ -x node_modules/audit65-fixture/cli.js && $(readlink node_modules/.bin/audit65) == ../audit65-fixture/cli.js ]]
python3 -B "$root/scripts/release/verify-npm-content.py" "$PWD" "$work/cache"
[[ $(node_modules/.bin/audit65) == fixture ]]
printf '%s\n' 'PASS real offline npm install and ci'
printf '\n// modified\n' >> node_modules/audit65-fixture/cli.js
status=0
python3 -B "$root/scripts/release/verify-npm-content.py" "$PWD" "$work/cache" > "$work/tampered" || status=$?
cat "$work/tampered"
[[ $status == 2 ]]
grep -q '^CONTENT_MISMATCH' "$work/tampered"
printf '%s\n' 'PASS modified installed content rejected'
