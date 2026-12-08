#!/usr/bin/env bash
# Run as a non-root user after installing the verified pinned dependencies.
set -euo pipefail
export PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin
export LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8 SHELLMAN_REQUIRE_EN_US_UTF8=1
if [[ $# != 3 ]]; then echo 'Usage: bash scripts/release/strict-gate.sh SOURCE_DIRECTORY DEPENDENCY_ARCHIVES_DIRECTORY NEW_LOG_DIRECTORY' >&2; exit 64; fi
src=$(realpath "$1"); deps=$(realpath "$2"); out=$(realpath -m "$3")
mkdir -- "$out"
exec > >(tee "$out/preflight.log") 2>&1
bad=0
while read -r hash file; do
  if ! (cd "$deps" && printf '%s  %s\n' "$hash" "$file" | sha256sum -c -); then bad=1; fi
done <<'PINS'
6c881ab0698e4e6ea235245f22832860544f17ba386442fe7e9d629f8cbedf87 shellcheck-v0.10.0.linux.x86_64.tar.xz
d055a11f0f9c5f8fe78b31d502c01dfe46ddf9c24f753aaddadaaff95fcc75ad bc_1.07.1-4_amd64.deb
69791a2e667258a54449cfa01ad0d8d198a4c6e27f02f21c864d0545efe18966 zsh_5.9-8+b24_amd64.deb
400c958c7fdb66a945cad32c0edc81cedcfface0059b5e2beb46097a457099bd zsh-common_5.9-8_all.deb
3d22cf6f84e762b3efbb0ffb1f24123e92ad83dd2e1268320dd246688e535a5f locales_2.41-12+deb13u3_all.deb
PINS
for tool in go bash sh zsh bc shellcheck python3; do command -v "$tool" || { echo "Missing tool: $tool"; bad=1; }; done
[[ $EUID != 0 ]] || { echo 'Non-root UID required'; bad=1; }
locale -a | grep -Eix 'en_US\.(utf8|UTF-8)' || { echo 'Missing genuine en_US.UTF-8 locale'; bad=1; }
if (( bad )); then echo 'BLOCKED: preflight failed'; exit 2; fi
shellcheck --version | tee "$out/shellcheck-version.txt"
grep -qx 'version: 0.10.0' "$out/shellcheck-version.txt"
printf '%s  %s\n' f35ae15a4677945428bdfe61ccc297490d89dd1e544cc06317102637638c6deb "$(command -v shellcheck)" | sha256sum -c -
zsh --version | tee "$out/zsh-version.txt"
grep -Eq '^zsh 5\.9([[:space:]]|$)' "$out/zsh-version.txt"
bc --version | tee "$out/bc-version.txt"
grep -Eq '^bc 1\.07\.1([[:space:]]|$)' "$out/bc-version.txt"
[[ $(locale charmap) == UTF-8 ]]
cd "$src"
go test -list '^Test' > "$out/inventory.txt"
[[ $(grep -c '^Test' "$out/inventory.txt") == 339 ]]
set +e
go test -json -count=1 -timeout=90m ./... > "$out/tests.jsonl" 2> "$out/tests.stderr"
status=$?
set -e
printf '%s\n' "$status" > "$out/go-test-exit.txt"
python3 - "$out" <<'PY'
import json, pathlib, sys
p=pathlib.Path(sys.argv[1])
expected=[x for x in (p/'inventory.txt').read_text().splitlines() if x.startswith('Test')]
results={}; active=set(); packages=set(); ended=set(); errors=[]
if len(expected)!=339 or len(set(expected))!=339: errors.append('Invalid inventory')
for line in (p/'tests.jsonl').read_text().splitlines():
    e=json.loads(line); t=e.get('Test'); a=e.get('Action'); pkg=e.get('Package')
    if not pkg:
        if t or a in ('run','pass','fail','skip','start'): errors.append('Missing package in test stream')
        continue
    if not t:
        if a=='start':
            if pkg in packages: errors.append(f'Duplicate package start: {pkg}')
            packages.add(pkg)
        elif a in ('pass','fail','skip'):
            if pkg not in packages or pkg in ended or a!='pass' or any(k[0]==pkg for k in active): errors.append(f'Package terminal: {pkg} {a}')
            ended.add(pkg)
        continue
    if pkg not in packages or pkg in ended: errors.append(f'Test outside package lifetime: {pkg} {t}')
    key=(pkg,t)
    if a=='run':
        if key in active or key in results: errors.append(f'Duplicate run: {key}')
        active.add(key)
    elif a in ('pass','fail','skip'):
        if key not in active or key in results: errors.append(f'Unexpected terminal: {key}')
        active.discard(key); results[key]=a
        if a!='pass': errors.append(f'{a}: {key}')
roots=[t for (pkg,t) in results if '/' not in t]
if sorted(roots)!=sorted(expected): errors.append('Top-level inventory mismatch')
if active: errors.append(f'Unfinished tests: {sorted(active)}')
if not packages or packages!=ended: errors.append('Package completion mismatch')
if int((p/'go-test-exit.txt').read_text()): errors.append('Nonzero go test exit')
print('Top-level terminal events:',len(roots),'Total terminal events:',len(results))
for error in errors: print(error)
if errors: sys.exit(1)
PY
go vet ./...
go build -o "$out/shellman-build" .
git diff --check
echo 'PASS: strict Go gate; VS Code integration remains separate.'
