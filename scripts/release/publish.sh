#!/usr/bin/env bash
# Publish only to explicitly selected marketplaces, using locally installed tools.
set +x
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: publish.sh [--execute --vsix FILE --deps DIR --npm-cache DIR --gate-log DIR] vscode|open-vsx [vscode|open-vsx]' \
    'Without --execute, print the plan only. No credentials are required.' \
    'For execution, set VSCE_PAT and/or OVSX_PAT in the environment.' \
    'Execution requires a prebuilt VSIX and a fresh strict gate run and verified npm cache.'
}

vsix=
deps=
npm_cache=
gate_log=
execute=0
vscode=0
open_vsx=0
while (($#)); do
  case $1 in
    --help|-h) usage; exit 0 ;;
    --execute) execute=1 ;;
    --vsix)
      [[ $# -ge 2 && -n $2 && -z $vsix ]] || { usage >&2; exit 2; }
      vsix=$2; shift ;;
    --npm-cache)
      [[ $# -ge 2 && -n $2 && -z $npm_cache ]] || { usage >&2; exit 2; }
      npm_cache=$2; shift ;;
    --deps|--gate-log)
      [[ $# -ge 2 && -n $2 ]] || { usage >&2; exit 2; }
      if [[ $1 == --deps ]]; then
        [[ -z $deps ]] || exit 2; deps=$2
      else
        [[ -z $gate_log ]] || exit 2; gate_log=$2
      fi
      shift ;;
    vscode) vscode=1 ;;
    open-vsx) open_vsx=1 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
if (( !vscode && !open_vsx )); then
  usage >&2
  exit 2
fi

if [[ -n $vsix && $vsix != /* ]]; then vsix=$PWD/$vsix; fi
if [[ -n $deps && $deps != /* ]]; then deps=$PWD/$deps; fi
if [[ -n $gate_log && $gate_log != /* ]]; then gate_log=$PWD/$gate_log; fi
if [[ -n $npm_cache && $npm_cache != /* ]]; then npm_cache=$PWD/$npm_cache; fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
if (( !execute )); then
  if (( vscode )); then printf '%s\n' 'PLAN: VS Code Marketplace'; fi
  if (( open_vsx )); then printf '%s\n' 'PLAN: Open VSX'; fi
  exit 0
fi

# Validate every selected target before allowing any marketplace operation.
if (( vscode )); then
  [[ -x node_modules/.bin/vsce ]] || { printf '%s\n' 'Missing local vsce; run npm ci.' >&2; exit 2; }
  [[ -n ${VSCE_PAT:-} ]] || { printf '%s\n' 'VSCE_PAT is required.' >&2; exit 2; }
fi
if (( open_vsx )); then
  [[ -x node_modules/.bin/ovsx ]] || { printf '%s\n' 'Missing local ovsx; run npm ci.' >&2; exit 2; }
  [[ -n ${OVSX_PAT:-} ]] || { printf '%s\n' 'OVSX_PAT is required.' >&2; exit 2; }
fi

[[ -n $vsix && -f $vsix && ! -L $vsix ]] || { printf '%s\n' 'A regular --vsix file is required.' >&2; exit 2; }
[[ -n $deps && -d $deps && -n $gate_log && ! -e $gate_log && ! -L $gate_log ]] || { printf '%s\n' 'Existing --deps directory and new --gate-log path are required.' >&2; exit 2; }
[[ -n $npm_cache && -d $npm_cache ]] || { printf '%s\n' 'Existing --npm-cache directory is required.' >&2; exit 2; }
# Logs must not change the source inventory during the gate.
root=$(pwd -P)
gate_log=$(realpath -m -- "$gate_log")
case $gate_log in "$root"|"$root"/*) printf '%s\n' 'Gate log must be outside the source tree.' >&2; exit 2 ;; esac
# Use a private snapshot so the verified bytes are the ones passed to both tools.
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
case $(realpath -- "$work") in "$root"|"$root"/*) printf '%s\n' 'Temporary workspace must be outside source tree.' >&2; exit 2 ;; esac
cp -- "$vsix" "$work/candidate.vsix"
fingerprint() {
  (unset VSCE_PAT OVSX_PAT; python3 "$root/scripts/release/release-fingerprint.py" "$root" "$work/candidate.vsix")
}
initial=$(fingerprint) || exit 25
# Copy source, Git metadata and installed publisher tools into the private tree.
# Reject dependency symlinks that escape the dependency directory.
(unset VSCE_PAT OVSX_PAT; python3 - "$root" "$work/source" <<'PY_COPY'
import shutil, sys
from pathlib import Path
root = Path(sys.argv[1])
shutil.copytree(root, sys.argv[2], symlinks=True)
deps = Path(sys.argv[2]) / 'node_modules'
if deps.is_symlink() or not deps.is_dir():
    raise SystemExit('Invalid node_modules directory')
for path in deps.rglob('*'):
    if path.is_symlink():
        target = Path(path.readlink())
        if target.is_absolute() or not path.resolve(strict=True).is_relative_to(deps):
            raise SystemExit(f'Unsafe dependency symlink: {path}')
    elif not (path.is_file() or path.is_dir()):
        raise SystemExit(f'Invalid dependency member: {path}')
PY_COPY
)
cd -- "$work/source"
snapshot_fingerprint() {
  (unset VSCE_PAT OVSX_PAT; python3 scripts/release/release-fingerprint.py "$PWD" "$work/candidate.vsix")
}
check_fingerprint() {
  local current
  current=$(snapshot_fingerprint) || exit 25
  [[ $current == "$initial" ]] || { printf '%s\n' 'Release snapshot changed; aborting.' >&2; exit 25; }
  current=$(fingerprint) || exit 25
  [[ $current == "$initial" ]] || { printf '%s\n' 'Release source or candidate changed; aborting.' >&2; exit 25; }
}
check_fingerprint
# Verify installed content against locked tarballs before running the gate.
(unset VSCE_PAT OVSX_PAT; python3 -B scripts/release/verify-npm-content.py "$PWD" "$npm_cache")
check_fingerprint
(unset VSCE_PAT OVSX_PAT; bash scripts/release/strict-gate.sh "$PWD" "$deps" "$gate_log")
check_fingerprint
(unset VSCE_PAT OVSX_PAT; python3 scripts/release/verify-vsix.py "$work/candidate.vsix")
# Do not send one marketplace's token to the other marketplace's tool.
if (( vscode )); then
  check_fingerprint
  printf '%s\n' 'Publishing to VS Code Marketplace...'
  (unset OVSX_PAT; exec "$PWD"/node_modules/.bin/vsce publish --packagePath "$work/candidate.vsix")
fi
if (( open_vsx )); then
  check_fingerprint
  printf '%s\n' 'Publishing to Open VSX...'
  (unset VSCE_PAT; exec "$PWD"/node_modules/.bin/ovsx publish "$work/candidate.vsix")
fi
printf '%s\n' 'DONE: all selected marketplace commands succeeded.'
