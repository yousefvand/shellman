import importlib.util, tempfile, pathlib, unittest
spec=importlib.util.spec_from_file_location('fingerprint',pathlib.Path(__file__).resolve().parents[1] / 'release' / 'release-fingerprint.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
class Test(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
  self.root=pathlib.Path(self.tmp.name)/'source'; self.root.mkdir(); (self.root/'node_modules').mkdir(); (self.root/'empty').mkdir(); (self.root/'empty').chmod(0o755); (self.root/'node_modules').chmod(0o755); self.candidate=self.root.parent/'a.vsix'; self.candidate.write_bytes(b'candidate')
 def digest(self): return m.fingerprint(self.root,self.candidate)
 def test_source_empty_directory(self):
  old=self.digest(); (self.root/'empty').rmdir(); self.assertNotEqual(old,self.digest())
 def test_source_directory_mode(self):
  old=self.digest(); (self.root/'empty').chmod(0o700); self.assertNotEqual(old,self.digest())
 def test_dependency_root_mode(self):
  old=self.digest(); (self.root/'node_modules').chmod(0o700); self.assertNotEqual(old,self.digest())
 def test_stable(self): self.assertEqual(self.digest(),self.digest())
if __name__=='__main__': unittest.main(verbosity=2)
