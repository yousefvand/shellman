#!/usr/bin/env python3
"""Check locked tarball bytes in npm's content-addressable cache; never install."""
import argparse
import base64
import hashlib
import json
from pathlib import Path


def audit(lockfile, cache):
    packages = json.loads(lockfile.read_text(encoding='utf-8'))['packages']
    results = []
    for name, metadata in sorted(packages.items()):
        if not name:
            continue
        try:
            algorithm, encoded = metadata['integrity'].split('-', 1)
            digest = base64.b64decode(encoded, validate=True)
            if algorithm != 'sha512' or len(digest) != 64:
                raise ValueError('unsupported integrity')
        except (KeyError, ValueError, TypeError, AttributeError):
            results.append((name, 'INVALID_INTEGRITY'))
            continue
        hexdigest = digest.hex()
        path = cache / '_cacache' / 'content-v2' / algorithm / hexdigest[:2] / hexdigest[2:4] / hexdigest[4:]
        try:
            if path.is_symlink() or not path.is_file():
                results.append((name, 'MISSING'))
                continue
            with path.open('rb') as stream:
                actual = hashlib.file_digest(stream, algorithm).digest()
            results.append((name, 'VERIFIED' if actual == digest else 'CORRUPT'))
        except OSError:
            results.append((name, 'UNREADABLE'))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('lockfile', type=Path)
    parser.add_argument('npm_cache', type=Path, help='npm config get cache')
    args = parser.parse_args()
    results = audit(args.lockfile, args.npm_cache)
    for name, status in results:
        print(f'{status}\t{name}')
    verified = sum(status == 'VERIFIED' for _, status in results)
    print(f'Verified {verified}/{len(results)} locked package entries (including optional packages).')
    return 0 if results and verified == len(results) else 2


if __name__ == '__main__':
    raise SystemExit(main())
