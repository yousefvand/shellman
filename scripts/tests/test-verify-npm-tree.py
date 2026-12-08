import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('tree', Path(__file__).resolve().parents[1] / 'release' / 'verify-npm-tree.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class TreeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = 'node_modules/demo'
        self.lock({self.key: {'version': '1.0.0'}})

    def lock(self, packages):
        (self.root / 'package-lock.json').write_text(json.dumps({'lockfileVersion': 3, 'packages': {'': {}, **packages}}))

    def install(self, path, name='demo', version='1.0.0'):
        p = self.root / path
        p.mkdir(parents=True)
        (p / 'package.json').write_text(json.dumps({'name': name, 'version': version}))
        return p

    def status(self, path=None):
        return dict(m.audit(self.root))[path or self.key]

    def test_match(self):
        self.install(self.key)
        self.assertEqual(self.status(), 'MATCH')

    def test_missing(self):
        self.assertEqual(self.status(), 'MISSING')

    def test_wrong_version(self):
        self.install(self.key, version='2')
        self.assertEqual(self.status(), 'MISMATCH')

    def test_wrong_name(self):
        self.install(self.key, name='other')
        self.assertEqual(self.status(), 'MISMATCH')

    def test_optional(self):
        self.lock({self.key: {'version': '1', 'optional': True}})
        self.assertEqual(self.status(), 'OPTIONAL_ABSENT')

    def test_extra(self):
        self.install('node_modules/extra', name='extra')
        self.assertEqual(self.status('node_modules/extra'), 'UNEXPECTED')

    def test_symlink(self):
        target = self.install('elsewhere')
        (self.root / 'node_modules').mkdir()
        (self.root / self.key).symlink_to(target, target_is_directory=True)
        self.assertEqual(self.status(), 'SYMLINK')

    def test_nested_scoped(self):
        key = self.key + '/node_modules/@scope/pkg'
        self.lock({self.key: {'version': '1.0.0'}, key: {'version': '1.0.0'}})
        self.install(self.key)
        self.install(key, name='@scope/pkg')
        self.assertEqual(self.status(key), 'MATCH')

    def test_duplicate_manifest_key(self):
        p = self.install(self.key)
        (p / 'package.json').write_text('{"name":"demo","version":"2","version":"1.0.0"}')
        self.assertEqual(self.status(), 'INVALID_MANIFEST')

    def test_traversal(self):
        self.lock({'node_modules/..': {'version': '1'}})
        with self.assertRaises(ValueError):
            m.audit(self.root)

    def test_special_modules_directory(self):
        p = self.install(self.key)
        p.parent.chmod(0o2775)
        self.assertEqual(self.status('node_modules'), 'INVALID_DIRECTORY')

    def test_special_scope_directory(self):
        key = 'node_modules/@scope/demo'
        self.lock({key: {'version': '1.0.0'}})
        p = self.install(key, name='@scope/demo')
        p.parent.chmod(0o1777)
        self.assertEqual(self.status('node_modules/@scope'), 'INVALID_DIRECTORY')

    def test_special_nested_modules_directory(self):
        key = self.key + '/node_modules/child'
        self.lock({self.key: {'version': '1.0.0'}, key: {'version': '1.0.0'}})
        p = self.install(key, name='child')
        (self.root / self.key / 'package.json').write_text('{"name":"demo","version":"1.0.0"}')
        p.parent.chmod(0o2775)
        self.assertEqual(self.status(self.key + '/node_modules'), 'INVALID_DIRECTORY')

    def test_scope_symlink(self):
        target = self.install('elsewhere', name='@scope/demo')
        (self.root / 'node_modules').mkdir()
        (self.root / 'node_modules/@scope').symlink_to(target, target_is_directory=True)
        self.assertEqual(self.status('node_modules/@scope'), 'SYMLINK')


if __name__ == '__main__':
    unittest.main(verbosity=2)
