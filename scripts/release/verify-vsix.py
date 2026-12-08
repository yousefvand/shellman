#!/usr/bin/env python3
"""Verify a candidate VSIX against this source tree; does not install or publish."""
import argparse
import json
from pathlib import Path
import sys
import stat
import zipfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
ASSETS = {'package.json', 'README.md', 'CHANGELOG.md', 'COMMANDS.md',
          'LICENSE.md', 'images/icon.png', 'images/banner.gif', 'images/for.gif',
          'images/math.gif', 'snippets/snippets.json'}
# VSCE normalizes these two archive paths, not the source filenames.
ARCHIVE_NAMES = {'README.md': 'readme.md', 'CHANGELOG.md': 'changelog.md'}


def archive_name(name):
    return 'extension/' + ARCHIVE_NAMES.get(name, name)


METADATA = {'[Content_Types].xml', 'extension.vsixmanifest'}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key: {key}')
        result[key] = value
    return result


def verify(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError('duplicate ZIP member')
        expected = METADATA | {archive_name(name) for name in ASSETS}
        allowed_dirs = {'extension/', 'extension/images/', 'extension/snippets/'}
        actual = set(names) - allowed_dirs
        if actual != expected:
            raise ValueError(f'package inventory mismatch: missing={sorted(expected - actual)}, unexpected={sorted(actual - expected)}')
        for info in archive.infolist():
            mode = stat.S_IFMT(info.external_attr >> 16) if info.create_system == 3 else 0
            if info.is_dir():
                if info.file_size != 0 or mode not in (0, stat.S_IFDIR):
                    raise ValueError(f'invalid directory member: {info.filename}')
            elif mode not in (0, stat.S_IFREG) or info.external_attr & 0x10:
                raise ValueError(f'non-regular file member: {info.filename}')
        if archive.testzip() is not None:
            raise ValueError('ZIP CRC failure')
        for name in ASSETS:
            data = archive.read(archive_name(name))
            if name == 'package.json':
                if json.loads(data, object_pairs_hook=unique_object) != json.loads((ROOT / name).read_bytes(), object_pairs_hook=unique_object):
                    raise ValueError('package.json differs from source')
            elif data != (ROOT / name).read_bytes():
                raise ValueError(f'asset differs from source: {name}')
        package = json.loads((ROOT / 'package.json').read_bytes())
        manifest = ET.fromstring(archive.read('extension.vsixmanifest'))
        ns = '{http://schemas.microsoft.com/developer/vsx-schema/2011}'
        if manifest.tag not in ('PackageManifest', ns + 'PackageManifest'):
            raise ValueError('invalid VSIX manifest root')
        prefix = ns if manifest.tag.startswith(ns) else ''
        identities = manifest.findall(f'{prefix}Metadata/{prefix}Identity')
        if len(identities) != 1:
            raise ValueError('expected one VSIX identity')
        for key, field in [('Id', 'name'), ('Version', 'version'), ('Publisher', 'publisher')]:
            if identities[0].get(key) != package[field]:
                raise ValueError(f'VSIX identity mismatch: {key}')
        types = ET.fromstring(archive.read('[Content_Types].xml'))
        if types.tag not in ('Types', '{http://schemas.openxmlformats.org/package/2006/content-types}Types'):
            raise ValueError('invalid content types root')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('vsix', type=Path)
    args = parser.parse_args()
    try:
        verify(args.vsix)
    except (OSError, ValueError, zipfile.BadZipFile, ET.ParseError, RuntimeError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        return 1
    print('PASS: VSIX inventory, CRC, source assets and identity')
    return 0


if __name__ == '__main__':
    sys.exit(main())
