#!/usr/bin/env python3
"""Compare installed regular files with SHA-512 locked npm tarballs, without extraction."""
import argparse
import base64
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import runpy
import re
import stat
import tarfile

TREE = runpy.run_path(str(Path(__file__).with_name('verify-npm-tree.py')))


def compare(package, raw, bins=()):
    bins = set(bins)
    expected = {}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        for member in archive:
            parts = member.name.rstrip('/').split('/')
            if parts[0] != 'package' or any(p in ('', '.', '..') or '\\' in p for p in parts):
                raise ValueError('unsafe tar path')
            rel = '/'.join(parts[1:])
            if rel in seen:
                raise ValueError('duplicate tar path')
            seen.add(rel)
            if member.isdir():
                continue
            if not rel or not member.isfile() or parts[1] == 'node_modules':
                raise ValueError('unsupported tar member')
            with archive.extractfile(member) as stream:
                # npm bin-links fix-bin (npm 10.9.2) normalizes only the
                # CRLF ending of a bin hashbang found in its first 2048 bytes.
                # Reject invalid UTF-8 rather than approximating npm's lossy rewrite.
                if rel in bins:
                    prefix = stream.read(2048)
                    if re.match(rb'^#![^\n]+\r\n', prefix):
                        raw_bin = prefix + stream.read()
                        text = raw_bin.decode('utf-8')
                        normalized = re.sub(r'^(#![^\n]+)\r\n', r'\1\n', text, count=1)
                        content_hash = hashlib.sha256(normalized.encode('utf-8')).digest()
                    else:
                        digest = hashlib.sha256(prefix)
                        for chunk in iter(lambda: stream.read(65536), b''):
                            digest.update(chunk)
                        content_hash = digest.digest()
                else:
                    content_hash = hashlib.file_digest(stream, 'sha256').digest()
                expected[rel] = (content_hash, bool(member.mode & 0o111) or rel in bins)
    actual = {}
    if package.lstat().st_mode & 0o7000:
        raise ValueError('special permission bits on package directory')
    for directory, dirs, files in os.walk(package, followlinks=False):
        base = Path(directory)
        if base == package and 'node_modules' in dirs:
            dirs.remove('node_modules')  # independently checked by tree verifier
        for name in dirs + files:
            path = base / name
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                if mode & 0o7000:
                    raise ValueError('special permission bits on installed directory')
                continue
            if not stat.S_ISREG(mode):
                raise ValueError('nonregular installed member')
            if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
                raise ValueError('special permission bits on installed file')
            rel = path.relative_to(package).as_posix()
            # npm can normalize group/other execute bits; owner execute is
            # required for intended executables, but no execute bit is allowed
            # on files that are not intended to be executable.
            intended = expected.get(rel, (None, False))[1]
            executable = bool(mode & (0o100 if intended else 0o111))
            with path.open('rb') as stream:
                actual[rel] = (hashlib.file_digest(stream, 'sha256').digest(), executable)
    return bool(expected) and expected == actual


def bin_mapping(meta):
    bins = meta.get('bin', {})
    if not isinstance(bins, dict):
        raise ValueError('unsupported bin metadata')
    for name, target in bins.items():
        if (not name or name in ('.', '..') or '/' in name or '\\' in name
                or not isinstance(target, str) or any(p in ('', '.', '..') or '\\' in p for p in target.split('/'))
                or target.split('/')[0] == 'node_modules'):
            raise ValueError('unsafe bin metadata')
    return bins


def audit_bins(root, inventory, lock):
    expected = {}
    directories = {root / 'node_modules' / '.bin'}
    for name, status in inventory:
        if status != 'MATCH':
            continue
        package = root / name
        parent = root / (name.rsplit('node_modules/', 1)[0] + 'node_modules')
        directory = parent / '.bin'
        directories.update((directory, package / 'node_modules' / '.bin'))
        for command, target in bin_mapping(lock[name]).items():
            link = directory / command
            if link in expected:
                raise ValueError('ambiguous bin command')
            expected[link] = package / target
    results = []
    rejected = {root / name for name, status in inventory if status in ('SYMLINK', 'INVALID_DIRECTORY')}
    for directory in sorted(directories):
        if any(parent in rejected for parent in (directory, *directory.parents)):
            continue  # tree audit already reports the invalid ancestor
        if directory.is_symlink() or (directory.exists() and (not directory.is_dir() or directory.lstat().st_mode & 0o7000)):
            results.append((directory.relative_to(root).as_posix(), 'BIN_INVALID_DIRECTORY'))
            continue
        actual = set(directory.iterdir()) if directory.is_dir() else set()
        wanted = {p for p in expected if p.parent == directory}
        for link in sorted(actual | wanted):
            if link not in wanted:
                status = 'BIN_UNEXPECTED'
            elif link not in actual:
                status = 'BIN_MISSING'
            else:
                target = expected[link]
                try:
                    good = (link.is_symlink() and os.readlink(link) == os.path.relpath(target, directory)
                            and target.is_file() and not target.is_symlink()
                            and bool(target.stat().st_mode & 0o100))
                except OSError:
                    good = False
                status = 'BIN_VERIFIED' if good else 'BIN_MISMATCH'
            results.append((link.relative_to(root).as_posix(), status))
    return results


def audit(root, cache):
    inventory = TREE['audit'](root)
    lock = TREE['load'](root / 'package-lock.json')['packages']
    results = []
    for name, status in inventory:
        if status != 'MATCH':
            results.append((name, status))
            continue
        try:
            algorithm, encoded = lock[name]['integrity'].split('-', 1)
            digest = base64.b64decode(encoded, validate=True)
            if algorithm != 'sha512' or len(digest) != 64:
                raise ValueError('invalid integrity')
            h = digest.hex()
            path = cache / '_cacache' / 'content-v2' / algorithm / h[:2] / h[2:4] / h[4:]
            if path.is_symlink() or not path.is_file():
                results.append((name, 'CACHE_MISSING'))
                continue
            raw = path.read_bytes()
            if hashlib.sha512(raw).digest() != digest:
                results.append((name, 'CACHE_CORRUPT'))
                continue
            results.append((name, 'VERIFIED' if compare(root / name, raw, bin_mapping(lock[name]).values()) else 'CONTENT_MISMATCH'))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError, EOFError):
            results.append((name, 'INVALID_CONTENT'))
    return results + audit_bins(root, inventory, lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    parser.add_argument('npm_cache', type=Path)
    args = parser.parse_args()
    try:
        results = audit(args.project, args.npm_cache)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f'INVALID: {exc}')
        return 2
    for name, status in results:
        print(f'{status}\t{name}')
    return 0 if any(s == 'VERIFIED' for _, s in results) and all(s in ('VERIFIED', 'OPTIONAL_ABSENT', 'BIN_VERIFIED') for _, s in results) else 2


if __name__ == '__main__':
    raise SystemExit(main())
