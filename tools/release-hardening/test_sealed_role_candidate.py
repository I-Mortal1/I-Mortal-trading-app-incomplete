"""I_Mortal sealed role archive custody policy tests; never runtime acceptance."""
import hashlib,importlib.util,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('role_custody_builder',Path(__file__).with_name('assemble_sealed_role_candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
 def archive(self,root,forbidden=False):
  source=root/'fixture.c';obj=root/'fixture.o';archive=root/'fixture.a'
  source.write_text('extern void EVP_PKEY_get_raw_private_key(void);void fixture(void){EVP_PKEY_get_raw_private_key();}' if forbidden else 'int public_fixture(void){return 1;}')
  subprocess.run(['/usr/bin/cc','-c',str(source),'-o',str(obj)],capture_output=True,check=True)
  subprocess.run(['/usr/bin/ar','rcsD',str(archive),str(obj)],capture_output=True,check=True)
  return archive.read_bytes()
 def test_real_archive_receipt_hash_without_authority(self):
  with tempfile.TemporaryDirectory() as d:
   raw=self.archive(Path(d));r=m.require_custody(raw)
   self.assertEqual(r['artifact_sha256'],hashlib.sha256(raw).hexdigest())
   self.assertFalse(r['production_ready']);self.assertFalse(r['hardware_non_exportability_proven'])
 def test_raw_private_api_denies(self):
  with tempfile.TemporaryDirectory() as d:
   raw=self.archive(Path(d),True)
   with self.assertRaises(ValueError):m.require_custody(raw)
 def test_non_archive_and_truncation_deny(self):
  for raw in (b'',b'PUBLIC_FIXTURE',b'\x7fELF',b'!<arch>\n'):
   with self.subTest(size=len(raw)),self.assertRaises(ValueError):m.require_custody(raw)
 def test_hash_substitution_denies(self):
  with tempfile.TemporaryDirectory() as d:
   raw=self.archive(Path(d))
   with patch.object(m.custody,'inspect_bytes',return_value=dict(no_known_forbidden_symbols=True,artifact_sha256='0'*64)):
    with self.assertRaises(ValueError):m.require_custody(raw)
 def test_inspection_error_denies(self):
  with tempfile.TemporaryDirectory() as d:
   raw=self.archive(Path(d))
   with patch.object(m.custody,'inspect_bytes',side_effect=ValueError('FIXTURE_DENIAL')):
    with self.assertRaises(ValueError):m.require_custody(raw)

if __name__=='__main__':unittest.main()
