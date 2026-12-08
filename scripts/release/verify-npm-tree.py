#!/usr/bin/env python3
"""Check installed npm package identities against a v3 lockfile (not file authenticity)."""
import argparse
import json
from pathlib import Path
import re
import stat

SEGMENT = r'(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+'
LOCK_PATH = re.compile(r'node_modules/' + SEGMENT + r'(?:/node_modules/' + SEGMENT + r')*\Z')


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key: {key}')
        result[key] = value
    return result


def load(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique)


def audit(root):
    lock = load(root / 'package-lock.json')
    if lock['lockfileVersion'] != 3:
        raise ValueError('expected lockfile version 3')
    packages = lock['packages']
    expected = {}
    for path, meta in packages.items():
        if not path:
            continue
        if not LOCK_PATH.fullmatch(path) or any(p in ('.', '..') for p in path.split('/')):
            raise ValueError(f'invalid lock path: {path}')
        if meta.get('link') or not isinstance(meta.get('version'), str):
            raise ValueError(f'unsupported lock entry: {path}')
        expected[path] = meta
    if not expected:
        raise ValueError('empty dependency inventory')
    found = {}

    def scan(directory):
        if directory.is_symlink():
            found[directory.relative_to(root).as_posix()] = 'SYMLINK'
            return
        if not directory.exists():
            return
        if not directory.is_dir() or directory.lstat().st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
            found[directory.relative_to(root).as_posix()] = 'INVALID_DIRECTORY'
            return
        for item in sorted(directory.iterdir()):
            if item.name in ('.bin', '.package-lock.json'):
                continue
            if item.name.startswith('@') and not item.is_symlink() and item.is_dir():
                if item.lstat().st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
                    found[item.relative_to(root).as_posix()] = 'INVALID_DIRECTORY'
                    continue
                for child in sorted(item.iterdir()):
                    check(child)
            else:
                check(item)

    def check(item):
        key = item.relative_to(root).as_posix()
        if item.is_symlink():
            found[key] = 'SYMLINK'
            return
        if not item.is_dir():
            found[key] = 'INVALID_DIRECTORY'
            return
        manifest = item / 'package.json'
        try:
            if manifest.is_symlink():
                raise ValueError('symlink manifest')
            data = load(manifest)
            meta = expected.get(key)
            if meta is None:
                found[key] = 'UNEXPECTED'
            else:
                name = key.rsplit('node_modules/', 1)[1]
                found[key] = ('MATCH' if data.get('name') == meta.get('name', name)
                              and data.get('version') == meta['version'] else 'MISMATCH')
        except (OSError, ValueError, AttributeError):
            found[key] = 'INVALID_MANIFEST'
        scan(item / 'node_modules')

    scan(root / 'node_modules')
    for path, meta in expected.items():
        if path not in found:
            found[path] = 'OPTIONAL_ABSENT' if meta.get('optional') is True else 'MISSING'
    return sorted(found.items())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    args = parser.parse_args()
    try:
        results = audit(args.project)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f'INVALID: {exc}')
        return 2
    for path, status in results:
        print(f'{status}\t{path}')
    matched = sum(status == 'MATCH' for _, status in results)
    print(f'{matched}/{len(results)} entries match; optional absences are reported separately.')
    return 0 if matched and all(s in ('MATCH', 'OPTIONAL_ABSENT') for _, s in results) else 2


if __name__ == '__main__':
    raise SystemExit(main())
