import base64
import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

AUDIT = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'release' / 'verify-npm-content.py'))['audit']

class ContentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = self.root / 'cache'
        self.pkg = self.root / 'node_modules/p'
        self.pkg.mkdir(parents=True)
        self.manifest = b'{"name":"p","version":"1.0.0"}'
        (self.pkg / 'package.json').write_bytes(self.manifest)
        (self.pkg / 'index.js').write_bytes(b'original')
        self.make_tar()

    def make_tar(self, extra=None, executable=False, bins=None, script=b'original'):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w:gz') as t:
            for name, data in [('package/package.json', self.manifest), ('package/index.js', script)] + ([extra] if extra else []):
                info = tarfile.TarInfo(name); info.size = len(data)
                if executable and name == "package/index.js": info.mode = 0o755
                t.addfile(info, io.BytesIO(data))
        raw = out.getvalue(); digest = hashlib.sha512(raw).digest(); h = digest.hex()
        self.blob = self.cache / '_cacache/content-v2/sha512' / h[:2] / h[2:4] / h[4:]
        self.blob.parent.mkdir(parents=True, exist_ok=True); self.blob.write_bytes(raw)
        (self.root / 'package-lock.json').write_text(json.dumps({'lockfileVersion':3,'packages':{'node_modules/p':{'version':'1.0.0','integrity':'sha512-'+base64.b64encode(digest).decode(), **({'bin': bins} if bins else {})}}}))

    def status(self):
        return dict(AUDIT(self.root, self.cache))['node_modules/p']

    def test_valid(self): self.assertEqual(self.status(), 'VERIFIED')
    def test_changed(self):
        (self.pkg / 'index.js').write_text('changed'); self.assertEqual(self.status(), 'CONTENT_MISMATCH')
    def test_extra(self):
        (self.pkg / 'extra').touch(); self.assertEqual(self.status(), 'CONTENT_MISMATCH')
    def test_missing(self):
        (self.pkg / 'index.js').unlink(); self.assertEqual(self.status(), 'CONTENT_MISMATCH')
    def test_corrupt(self):
        self.blob.write_bytes(b'bad'); self.assertEqual(self.status(), 'CACHE_CORRUPT')
    def test_missing_cache(self):
        self.blob.unlink(); self.assertEqual(self.status(), 'CACHE_MISSING')
    def test_traversal(self):
        self.make_tar(('package/../bad', b'x')); self.assertEqual(self.status(), 'INVALID_CONTENT')
    def test_duplicate(self):
        self.make_tar(('package/index.js', b'original')); self.assertEqual(self.status(), 'INVALID_CONTENT')
    def test_symlink(self):
        (self.pkg / 'index.js').unlink(); (self.pkg / 'index.js').symlink_to('package.json'); self.assertEqual(self.status(), 'INVALID_CONTENT')

    def test_unexpected_executable(self):
        (self.pkg / 'index.js').chmod(0o755)
        self.assertEqual(self.status(), 'CONTENT_MISMATCH')
    def test_missing_executable(self):
        self.make_tar(executable=True)
        self.assertEqual(self.status(), 'CONTENT_MISMATCH')
    def test_expected_executable(self):
        self.make_tar(executable=True)
        (self.pkg / 'index.js').chmod(0o755)
        self.assertEqual(self.status(), 'VERIFIED')
    def bin_fixture(self):
        self.make_tar(bins={'p': 'index.js'})
        (self.pkg / 'index.js').chmod(0o755)
        directory = self.pkg.parent / '.bin'
        directory.mkdir()
        link = directory / 'p'
        link.symlink_to('../p/index.js')
        return link
    def test_valid_bin(self):
        self.bin_fixture()
        self.assertEqual(self.status(), 'VERIFIED')
        self.assertEqual(dict(AUDIT(self.root, self.cache))['node_modules/.bin/p'], 'BIN_VERIFIED')
    def test_wrong_bin(self):
        link = self.bin_fixture(); link.unlink(); link.symlink_to('../p/package.json')
        self.assertEqual(dict(AUDIT(self.root, self.cache)).get('node_modules/.bin/p'), 'BIN_MISMATCH')
    def test_missing_bin(self):
        self.bin_fixture().unlink()
        self.assertEqual(dict(AUDIT(self.root, self.cache)).get('node_modules/.bin/p'), 'BIN_MISSING')
    def test_unexpected_bin(self):
        directory = self.pkg.parent / '.bin'; directory.mkdir()
        (directory / 'rogue').symlink_to('../p/index.js')
        self.assertEqual(dict(AUDIT(self.root, self.cache)).get('node_modules/.bin/rogue'), 'BIN_UNEXPECTED')

    def test_group_only_executable(self):
        (self.pkg / 'index.js').chmod(0o654)
        self.assertEqual(self.status(), 'CONTENT_MISMATCH')
    def test_other_only_executable(self):
        (self.pkg / 'index.js').chmod(0o645)
        self.assertEqual(self.status(), 'CONTENT_MISMATCH')
    def test_special_mode_bits(self):
        for mode in (0o4644, 0o2644, 0o1644):
            with self.subTest(mode=oct(mode)):
                (self.pkg / 'index.js').chmod(mode)
                self.assertEqual(self.status(), 'INVALID_CONTENT')
    def test_executable_owner_only(self):
        self.make_tar(executable=True)
        (self.pkg / 'index.js').chmod(0o744)
        self.assertEqual(self.status(), 'VERIFIED')

    def test_special_package_directory(self):
        self.pkg.chmod(0o2775)
        self.assertEqual(self.status(), 'INVALID_CONTENT')

    def test_special_nested_directory(self):
        directory = self.pkg / 'empty'
        directory.mkdir()
        directory.chmod(0o1777)
        self.assertEqual(self.status(), 'INVALID_CONTENT')

    def test_special_bin_directory(self):
        link = self.bin_fixture()
        link.parent.chmod(0o2775)
        self.assertEqual(dict(AUDIT(self.root, self.cache)).get('node_modules/.bin'), 'BIN_INVALID_DIRECTORY')

    def test_modules_symlink_not_traversed_for_bins(self):
        modules = self.pkg.parent
        elsewhere = self.root / 'elsewhere'
        modules.rename(elsewhere)
        modules.symlink_to(elsewhere, target_is_directory=True)
        directory = elsewhere / '.bin'
        directory.mkdir()
        (directory / 'rogue').touch()
        results = dict(AUDIT(self.root, self.cache))
        self.assertEqual(results['node_modules'], 'SYMLINK')
        self.assertNotIn('node_modules/.bin/rogue', results)

    def test_npm_bin_crlf_hashbang(self):
        raw = b'#!/usr/bin/env node\r\nconsole.log(1);\r\n'
        self.make_tar(bins={'p': 'index.js'}, script=raw)
        script = self.pkg / 'index.js'
        script.write_bytes(raw.replace(b'\r\n', b'\n', 1))
        script.chmod(0o755)
        self.assertEqual(self.status(), 'VERIFIED')
        script.write_bytes(raw)
        self.assertEqual(self.status(), 'CONTENT_MISMATCH')
        script.write_bytes(raw.replace(b'\r\n', b'\n'))
        self.assertEqual(self.status(), 'CONTENT_MISMATCH')

    def test_non_bin_crlf_is_not_normalized(self):
        raw = b'#!/usr/bin/env node\r\nconsole.log(1);\r\n'
        self.make_tar(script=raw, executable=True)
        script = self.pkg / 'index.js'
        script.write_bytes(raw.replace(b'\r\n', b'\n', 1))
        script.chmod(0o755)
        self.assertEqual(self.status(), 'CONTENT_MISMATCH')

    def test_bin_long_hashbang_not_normalized(self):
        raw = b'#!' + b'a' * 2048 + b'\r\n'
        self.make_tar(bins={'p': 'index.js'}, script=raw)
        script = self.pkg / 'index.js'
        script.write_bytes(raw)
        script.chmod(0o755)
        self.assertEqual(self.status(), 'VERIFIED')
        script.write_bytes(raw.replace(b'\r\n', b'\n', 1))
        self.assertEqual(self.status(), 'CONTENT_MISMATCH')

if __name__ == '__main__': unittest.main()
