#!/usr/bin/env bash
# Offline regression tests. Never call the actual marketplace tools.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/source/scripts/release"
cp -- "$(dirname -- "${BASH_SOURCE[0]}")/../release/"{publish.sh,release-fingerprint.py} "$work/source/scripts/release/"
printf original > "$work/source/release-source.txt"
mkdir -p "$work/source/node_modules/.bin" "$work/deps" "$work/cache"
cat > "$work/source/scripts/release/strict-gate.sh" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $PWD != "$ORIGINAL_SOURCE" && $# == 3 && $1 == "$PWD" && -d $2 && ! -e $3 && ! ${VSCE_PAT+x} && ! ${OVSX_PAT+x} ]]
mkdir "$3"
if [[ ${GATE_EXIT:-0} != 0 ]]; then exit "$GATE_EXIT"; fi
touch "$3/passed"
if [[ ${MUTATE_DEP:-0} == 1 ]]; then printf changed > node_modules/fixture; fi
if [[ ${MUTATE_ORIGINAL_DEP:-0} == 1 ]]; then printf changed > "$ORIGINAL_SOURCE/node_modules/fixture"; fi
if [[ ${MUTATE_ORIGINAL:-0} == 1 ]]; then printf changed > "$ORIGINAL_SOURCE/release-source.txt"; fi
if [[ ${MUTATE_GATE:-0} == 1 ]]; then printf changed > release-source.txt; fi
MOCK
printf 'candidate' > "$work/input.vsix"
cat > "$work/source/scripts/release/verify-vsix.py" <<'MOCK'
import os, sys
from pathlib import Path
assert Path.cwd() != Path(os.environ['ORIGINAL_SOURCE'])
assert 'VSCE_PAT' not in os.environ and 'OVSX_PAT' not in os.environ
assert Path(sys.argv[1]).read_bytes() == b'candidate'
assert Path(os.environ['CALLS']).with_name('gate-log').joinpath('passed').is_file()
if os.environ.get('MUTATE_VERIFY') == '1':
    Path('release-source.txt').write_text('changed')
sys.exit(int(os.environ.get('VERIFY_EXIT', '0')))
MOCK
cat > "$work/source/scripts/release/verify-npm-content.py" <<'MOCK'
import os, sys
from pathlib import Path
assert Path.cwd() != Path(os.environ['ORIGINAL_SOURCE'])
assert Path(sys.argv[1]) == Path.cwd()
assert Path(sys.argv[2]).is_dir()
assert not Path(os.environ['CALLS']).with_name('gate-log').exists()
assert 'VSCE_PAT' not in os.environ and 'OVSX_PAT' not in os.environ
sys.exit(int(os.environ.get('NPM_VERIFY_EXIT', '0')))
MOCK
export ORIGINAL_SOURCE="$work/source"
export CALLS="$work/calls"
export VSCE_PAT=fixture-vsce OVSX_PAT=fixture-ovsx
cat > "$work/source/node_modules/.bin/vsce" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $0 == "$PWD/node_modules/.bin/vsce" && $# == 3 && $1 == publish && $2 == --packagePath && $(cat "$3") == candidate && $VSCE_PAT == fixture-vsce && ! ${OVSX_PAT+x} ]]
printf 'vsce\n' >> "$CALLS"
if [[ ${MUTATE_VSCE:-0} == 1 ]]; then printf changed > "$3"; fi
exit "${VSCE_EXIT:-0}"
MOCK
cat > "$work/source/node_modules/.bin/ovsx" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $0 == "$PWD/node_modules/.bin/ovsx" && $# == 2 && $1 == publish && $(cat "$2") == candidate && $OVSX_PAT == fixture-ovsx && ! ${VSCE_PAT+x} ]]
printf 'ovsx\n' >> "$CALLS"
exit "${OVSX_EXIT:-0}"
MOCK
chmod +x "$work/source/node_modules/.bin/"*
check() {
  local name=$1 expected=$2 calls=$3 status=0
  shift 3
  if [[ -n ${PUBLISH_TEST_FILTER:-} && ! $name =~ $PUBLISH_TEST_FILTER ]]; then return 0; fi
  rm -rf -- "$work/gate-log"
  : > "$CALLS"
  printf original > "$work/source/release-source.txt"
  printf original > "$work/source/node_modules/fixture"
  "$@" > "$work/output" 2>&1 || status=$?
  if [[ $status != "$expected" || $(cat "$CALLS") != "$calls" ]] || grep -q 'fixture-vsce\|fixture-ovsx' "$work/output"; then
    printf 'FAIL %s (status %s)\n' "$name" "$status"; cat "$work/output"; exit 1
  fi
  if (( status != 0 )) && grep -q '^DONE:' "$work/output"; then exit 1; fi
  printf 'PASS %s\n' "$name"
}
script="$work/source/scripts/release/publish.sh"
check no-target 2 '' bash "$script"
check invalid-target 2 '' bash "$script" --execute unknown
check dry-run 0 '' bash "$script" vscode open-vsx
check help 0 '' bash "$script" --help
check vscode-only 0 vsce bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
check open-vsx-only 0 ovsx bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" open-vsx
check both 0 $'vsce\novsx' bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
check duplicate 0 vsce bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode vscode
check missing-second-token 2 '' env -u OVSX_PAT bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
check missing-first-token 2 '' env -u VSCE_PAT bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
check first-failure 17 vsce env VSCE_EXIT=17 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
check second-failure 19 $'vsce\novsx' env OVSX_EXIT=19 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
check trace 0 vsce bash -x "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
check missing-vsix 2 '' bash "$script" --execute vscode
check verifier-failure 23 '' env VERIFY_EXIT=23 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
check nonexistent-vsix 2 '' bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/missing.vsix" vscode
ln -s "$work/input.vsix" "$work/link.vsix"
check symlink-vsix 2 '' bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/link.vsix" vscode
check missing-deps 2 '' bash "$script" --execute --npm-cache "$work/cache" --deps "$work/nonexistent" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
mkdir "$work/existing-log"
check existing-gate-log 2 '' bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/existing-log" --vsix "$work/input.vsix" vscode
check missing-gate-args 2 '' bash "$script" --execute --vsix "$work/input.vsix" vscode
check gate-failure 24 '' env GATE_EXIT=24 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
check original-source-mutation 25 '' env MUTATE_ORIGINAL=1 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
check gate-source-mutation 25 '' env MUTATE_GATE=1 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
check verifier-source-mutation 25 '' env MUTATE_VERIFY=1 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
check first-tool-package-mutation 25 vsce env MUTATE_VSCE=1 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
ln -s "$work/input.vsix" "$work/source/node_modules/escape"
check escaping-dependency-link 25 '' bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
rm "$work/source/node_modules/escape"
ln -s .bin/vsce "$work/source/node_modules/internal-link"
check internal-dependency-link 0 vsce bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode

check snapshot-dependency-mutation 25 '' env MUTATE_DEP=1 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
check original-dependency-mutation 25 '' env MUTATE_ORIGINAL_DEP=1 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode

check npm-verifier-failure 26 '' env NPM_VERIFY_EXIT=26 bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
check missing-npm-cache 2 '' bash "$script" --execute --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode
rm "$work/source/node_modules/.bin/ovsx"
check missing-second-tool 2 '' bash "$script" --execute --npm-cache "$work/cache" --deps "$work/deps" --gate-log "$work/gate-log" --vsix "$work/input.vsix" vscode open-vsx
