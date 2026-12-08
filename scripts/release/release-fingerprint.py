#!/usr/bin/env python3
"""Digest release source files and candidate bytes, without following symlinks."""
import hashlib
import os
from pathlib import Path
import stat
import sys


def fingerprint(root, candidate):
    digest = hashlib.sha256()
    def add(path, label):
        mode = path.lstat().st_mode
        if not stat.S_ISREG(mode):
            raise ValueError(f'not a regular file: {path}')
        content = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(os.fsencode(label) + b'\0' + str(mode).encode() + b'\0' + content.encode() + b'\0')
    def add_dir(path):
        mode = path.lstat().st_mode
        if not stat.S_ISDIR(mode):
            raise ValueError(f'not a directory: {path}')
        digest.update(os.fsencode(path.relative_to(root)) + b'\0dir\0' + str(mode).encode() + b'\0')
    def fail(error):
        raise error
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        base = Path(directory)
        add_dir(base)
        if base == root:
            dirs[:] = [d for d in dirs if d not in {'.git', 'node_modules'}]
        dirs.sort()
        for name in dirs:
            if (base / name).is_symlink():
                raise ValueError(f'symlink directory: {base / name}')
        for name in sorted(files):
            path = base / name
            add(path, path.relative_to(root))
    deps = root / 'node_modules'
    if deps.is_symlink() or not deps.is_dir():
        raise ValueError('invalid node_modules directory')
    add_dir(deps)
    for directory, dirs, files in os.walk(deps, followlinks=False, onerror=fail):
        base = Path(directory)
        for name in sorted(dirs + files):
            path = base / name
            mode = path.lstat().st_mode
            label = path.relative_to(root)
            if stat.S_ISLNK(mode):
                target = path.readlink()
                if target.is_absolute() or not path.resolve(strict=True).is_relative_to(deps):
                    raise ValueError(f'unsafe dependency symlink: {path}')
                digest.update(os.fsencode(label) + b'\0link\0' + os.fsencode(target) + b'\0')
            elif stat.S_ISDIR(mode):
                add_dir(path)
            else:
                add(path, label)
        dirs.sort()
    add(candidate, '@candidate-vsix')
    return digest.hexdigest()


if __name__ == '__main__':
    try:
        print(fingerprint(Path(sys.argv[1]).resolve(), Path(sys.argv[2])))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        sys.exit(1)
