# Development tools

These scripts are for maintainers only and are excluded from the VSIX by `.vscodeignore`.
The extension's snippets, generator, and Go tests remain in their original locations.

## Layout

- `build/`: cross-platform generator binary builds (output remains in root `bin/`).
- `release/`: publishing, strict pre-release gate, and verification helpers.
- `tests/`: offline shell and Python regression tests for the maintainer tools.
- `legacy/`: original ad hoc shell-to-JSON converter and archive fixture; not used by the main build or release workflow.

## Commands (from the repository root)

```sh
go run build.go
go test ./...
bash scripts/build/make-binaries.sh --all
bash scripts/release/publish.sh vscode open-vsx
```

The last command prints a publication plan only. For actual publishing, use the existing `--execute` options and required credentials; see `bash scripts/release/publish.sh --help`. No publishing is performed by the tests.

Run the maintainer regression tests without network access:

```sh
for test in scripts/tests/test-*.py; do
    python3 -B "$test" || exit 1
done
for test in scripts/tests/test-*.sh; do
    bash "$test" || exit 1
done
```

The Python test filenames contain hyphens, so invoke them directly rather than relying on standard unittest discovery. The strict gate still requires the original pinned dependency archives, non-root execution, and an authentic `en_US.UTF-8` locale.

## Path changes

- `make-binaries.sh` → `scripts/build/make-binaries.sh`
- `publish.sh`, `strict-gate.sh`, and the non-test Python helpers → `scripts/release/`
- `test-*.py` and `test-*.sh` → `scripts/tests/`
- `bash2json.js`, `test.sh`, and `z.txt` → `scripts/legacy/`

All original source files have been retained. Update any external commands or CI configurations that refer to the old paths.
