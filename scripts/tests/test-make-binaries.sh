#!/usr/bin/env bash
# Offline regression tests for the binary build wrapper.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/scripts/build"
cp -- "$(dirname -- "${BASH_SOURCE[0]}")/../build/make-binaries.sh" "$work/scripts/build/"
mkdir "$work/mock" "$work/bin"
export PATH="$work/mock:$PATH" CALLS="$work/calls"
cat > "$work/mock/go" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $1 == build && $2 == -o && $4 == build.go && $CGO_ENABLED == 0 ]]
printf '%s-%s\n' "$GOOS" "$GOARCH" >> "$CALLS"
[[ ${FAIL_TARGET:-} != "$GOOS-$GOARCH" ]] || exit 17
[[ ${EMPTY_TARGET:-} != "$GOOS-$GOARCH" ]] || exit 0
printf '%s-%s\n' "$GOOS" "$GOARCH" > "$3"
MOCK
chmod +x "$work/mock/go"
printf 'old\n' > "$work/bin/build-linux-amd64"
printf 'keep\n' > "$work/bin/unrelated"
run() { bash "$work/scripts/build/make-binaries.sh" "$@"; }
reject() { if run "$@"; then echo 'Unexpected success' >&2; exit 1; fi; }
run --help
reject
reject bogus
reject linux-amd64 linux-amd64
reject mac-amd64 darwin-amd64
[[ ! -e $CALLS && $(cat "$work/bin/build-linux-amd64") == old ]]
echo 'PASS: help and invalid requests preserve files'
export FAIL_TARGET=windows-amd64
reject linux-amd64 windows-amd64
unset FAIL_TARGET
[[ $(cat "$work/bin/build-linux-amd64") == old && ! -e $work/bin/build-windows-amd64.exe ]]
echo 'PASS: failed second build preserves existing artifacts'
export EMPTY_TARGET=linux-amd64
reject linux-amd64
unset EMPTY_TARGET
[[ $(cat "$work/bin/build-linux-amd64") == old ]]
echo 'PASS: missing output rejected'
run --all
for t in linux-amd64 darwin-amd64 darwin-arm64 windows-amd64; do
  f=build-$t; [[ $t != windows-* ]] || f+=.exe
  [[ $(cat "$work/bin/$f") == "$t" ]]
done
[[ $(cat "$work/bin/unrelated") == keep ]]
echo 'PASS: all four targets and unrelated file preserved'
run mac-amd64
[[ $(cat "$work/bin/build-darwin-amd64") == darwin-amd64 ]]
echo 'PASS: legacy mac alias'
rm "$work/bin/build-linux-amd64"
ln -s unrelated "$work/bin/build-linux-amd64"
reject linux-amd64
[[ $(cat "$work/bin/unrelated") == keep ]]
echo 'PASS: symlink destination rejected'
[[ -z $(find "$work/bin" -name '.build.*' -print) ]]
echo 'PASS: staging cleanup'
mv "$work/bin" "$work/old-bin"
ln -s old-bin "$work/bin"
reject linux-amd64
echo 'PASS: symlink bin rejected'
