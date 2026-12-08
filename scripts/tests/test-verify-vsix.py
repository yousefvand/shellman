#!/usr/bin/env python3
"""Synthetic ZIP regression tests; not a real VSCE package."""
import importlib.util
import json
from pathlib import Path
import tempfile
import stat
import unittest
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('verifier', ROOT / 'scripts' / 'release' / 'verify-vsix.py')
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'fixture.vsix'
        self.files = {verifier.archive_name(n): (ROOT / n).read_bytes() for n in verifier.ASSETS}
        p = json.loads((ROOT / 'package.json').read_bytes())
        self.files['extension.vsixmanifest'] = f'<PackageManifest><Metadata><Identity Id="{p["name"]}" Version="{p["version"]}" Publisher="{p["publisher"]}"/></Metadata></PackageManifest>'.encode()
        self.files['[Content_Types].xml'] = b'<Types/>'

    def write(self):
        with zipfile.ZipFile(self.path, 'w') as archive:
            for name, data in self.files.items():
                archive.writestr(name, data)

    def reject(self):
        self.write()
        with self.assertRaises(ValueError):
            verifier.verify(self.path)

    def test_valid(self):
        self.write()
        verifier.verify(self.path)

    def test_namespaced_metadata(self):
        self.files['extension.vsixmanifest'] = self.files['extension.vsixmanifest'].replace(b'<PackageManifest>', b'<PackageManifest xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">')
        self.files['[Content_Types].xml'] = b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
        self.files['extension/images/'] = b''
        self.write()
        verifier.verify(self.path)

    def test_document_names(self):
        self.assertIn('extension/readme.md', self.files)
        self.assertIn('extension/changelog.md', self.files)
        self.files['extension/README.md'] = self.files.pop('extension/readme.md')
        self.reject()

    def test_changed_readme(self):
        self.files['extension/readme.md'] = b'changed'
        self.reject()

    def test_unexpected_test_script(self):
        self.files['extension/test.sh'] = b'#!/bin/sh\n'
        self.reject()

    def test_missing_asset(self):
        del self.files['extension/images/icon.png']
        self.reject()

    def test_unexpected_source(self):
        self.files['extension/build.go'] = b'private'
        self.reject()

    def test_traversal(self):
        self.files['extension/../escape'] = b'x'
        self.reject()

    def test_changed_snippets(self):
        self.files['extension/snippets/snippets.json'] = b'{}'
        self.reject()

    def test_changed_package(self):
        self.files['extension/package.json'] = b'{}'
        self.reject()

    def test_wrong_identity(self):
        self.files['extension.vsixmanifest'] = self.files['extension.vsixmanifest'].replace(b'7.0.0', b'6.0.0')
        self.reject()

    def test_symlink_asset(self):
        self.write()
        name = 'extension/images/icon.png'
        with zipfile.ZipFile(self.path, 'w') as archive:
            for key, data in self.files.items():
                if key == name:
                    info = zipfile.ZipInfo(key)
                    info.create_system = 3
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    archive.writestr(info, data)
                else:
                    archive.writestr(key, data)
        with self.assertRaises(ValueError):
            verifier.verify(self.path)

    def test_directory_payload(self):
        self.files['extension/images/'] = b'hidden payload'
        self.reject()

    def test_duplicate_json_key(self):
        self.files['extension/package.json'] = self.files['extension/package.json'].replace(b'"name":', b'"name": "wrong", "name":', 1)
        self.reject()

    def test_wrong_xml_root(self):
        self.files['[Content_Types].xml'] = b'<Other/>'
        self.reject()

    def test_duplicate(self):
        self.write()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(self.path, 'a') as archive:
                archive.writestr('extension/package.json', b'{}')
        with self.assertRaises(ValueError):
            verifier.verify(self.path)


if __name__ == '__main__':
    unittest.main(verbosity=2)
