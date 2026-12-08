import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('verifier', Path(__file__).resolve().parents[1] / 'release' / 'verify-npm-cache.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class CacheTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lock = self.root / 'package-lock.json'
        self.data = b'fixture tarball bytes'
        digest = hashlib.sha512(self.data).digest()
        self.integrity = 'sha512-' + base64.b64encode(digest).decode()
        h = digest.hex()
        self.path = self.root / '_cacache' / 'content-v2' / 'sha512' / h[:2] / h[2:4] / h[4:]
        self.path.parent.mkdir(parents=True)
        self.write_lock(self.integrity)

    def write_lock(self, integrity):
        self.lock.write_text(json.dumps({'packages': {'': {}, 'node_modules/demo': {'integrity': integrity}}}))

    def check(self, status):
        self.assertEqual(m.audit(self.lock, self.root), [('node_modules/demo', status)])

    def test_valid(self):
        self.path.write_bytes(self.data)
        self.check('VERIFIED')

    def test_missing(self):
        self.check('MISSING')

    def test_corrupt(self):
        self.path.write_bytes(b'changed')
        self.check('CORRUPT')

    def test_invalid_integrity(self):
        self.write_lock('sha512-invalid')
        self.check('INVALID_INTEGRITY')

    def test_symlink(self):
        target = self.root / 'target'
        target.write_bytes(self.data)
        self.path.symlink_to(target)
        self.check('MISSING')


if __name__ == '__main__':
    unittest.main(verbosity=2)
