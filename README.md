# shellman

[![GitHub release](https://img.shields.io/github/release/yousefvand/shellman.svg?style=plastic)](https://github.com/yousefvand/shellman/releases)
[![GitHub license](https://img.shields.io/github/license/yousefvand/shellman.svg?style=plastic)](https://github.com/yousefvand/shellman/blob/master/LICENSE.md)
[![GitHub stars](https://img.shields.io/github/stars/yousefvand/shellman.svg?style=plastic)](https://github.com/yousefvand/shellman/stargazers)
[![GitHub issues](https://img.shields.io/github/forks/yousefvand/shellman.svg?style=plastic)](https://github.com/yousefvand/shellman/forks)
[![GitHub issues](https://img.shields.io/github/issues/yousefvand/shellman.svg?style=plastic)](https://github.com/yousefvand/shellman/issues)

## Shell scripting snippet

Learn easy Shell Scripting with `Shellman`, examples included. [Download](https://github.com/yousefvand/shellman-ebook) free ebook (pdf, epub). Reading the `Basics` part of the book is strongly recommended if you are new to `Shell Scripting`.

Read [Shellman story on medium](https://medium.com/@remisa.yousefvand/shellman-reborn-f2cc948ce3fc) (3 min read).

## POSIX sh and Bash support

Shellman 7.0.0 supports POSIX `sh` scripting alongside Bash. The snippets have been reviewed for correctness and improved portability, using POSIX shell syntax wherever practical and removing unnecessary Bash-specific constructs (bashisms).

- For portable shell scripts, use `#!/bin/sh` and choose snippets compatible with POSIX `sh`.
- Bash-specific features remain available, including indexed arrays. The array snippets identify their Bash requirements in the generated code; some require Bash 4.4 or newer. Use `#!/usr/bin/env bash` when using Bash-specific snippets.
- POSIX shell syntax does not guarantee portability of external commands. Some snippets require additional utilities (such as `curl`, `git`, or `bc`), particular command options, or platform-specific tools.

The extension provides snippets for the VS Code `shellscript` language mode; it does not automatically select snippets based on the script's shebang. Not every snippet is POSIX-compatible. Check the generated code and its dependencies for your target shell and operating system.

![for in range](https://github.com/yousefvand/shellman/raw/master/images/for.gif)

![math square root](https://github.com/yousefvand/shellman/raw/master/images/math.gif)

![fn/fx: simple banner](https://github.com/yousefvand/shellman/raw/master/images/banner.gif)

Instead of language specific syntax, here `Shell Scripting`, `Shellman` focuses on programming concepts. These concepts are grouped under `namespaces`. For example `string` namespace to name a few contains:

- concat
- length
- reverse
- toLower
- toUpper
- trim
- ...

to activate desired `snippet` you need to type `string` and select desired `snippet` from listed `snippets` i.e. `string reverse`. Using <kbd>TAB</kbd> key fill needed info and you are done.

Sometimes doing a job takes more than a `snippet`. `Shellman` has ready to use functions to put into your code if you type `fn`, and selected function usage is available after typing `fx`. For example the function to create a banner with desired text can be accessed via `fn banner simple` and to call this function the `snippet` is `fx banner simple`. Pass required parameters and a banner with your text would be printed.

### List of [commands](https://github.com/yousefvand/shellman/blob/master/COMMANDS.md)

### [Full release Notes](https://github.com/yousefvand/shellman/blob/master/CHANGELOG.md)

### [Contribution](https://github.com/yousefvand/shellman/blob/master/nsroot/README.md)

## Development and release

Run the following commands from the repository root. Go is required to generate snippets and run the Go tests. The build and release tools use Bash; release verification and maintainer tests also use Python 3 and, where required, Node.js/npm. These are development tools, not dependencies of the installed VS Code extension.

### Generate snippets and command documentation

```sh
go run build.go
```

This regenerates `snippets/snippets.json` and `COMMANDS.md` from `nsroot/`.

### Run the Go regression tests

```sh
go test ./...
```

### Build generator binaries for all supported targets

```sh
bash scripts/build/make-binaries.sh --all
```

The binaries are written to `bin/`.

### Preview the release plan

```sh
bash scripts/release/publish.sh vscode open-vsx
```

This command only prints the publication plan; it does not publish to either marketplace. Actual publication requires `--execute`, the required release artifacts, validation and credentials. For the available options, run:

```sh
bash scripts/release/publish.sh --help
```

### Maintainer tests

```sh
for test in scripts/tests/test-*.py; do
    python3 -B "$test" || exit 1
done
for test in scripts/tests/test-*.sh; do
    bash "$test" || exit 1
done
```

For the development directory layout, strict validation prerequisites and further release instructions, see [Development tools](https://github.com/yousefvand/shellman/blob/master/scripts/README.md). Full strict validation and VS Code integration testing remain release prerequisites.

To build and verify a local Marketplace package (documentation links are already absolute):

```sh
npx --no-install vsce package --no-rewrite-relative-links
python3 scripts/release/verify-vsix.py shellman-7.0.0.vsix
```
