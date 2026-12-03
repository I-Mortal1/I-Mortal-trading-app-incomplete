"""Compiled public fixtures verify packaging only, never issuer custody."""
import hashlib,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import candidate_custody as policy

class Tests(unittest.TestCase):
 def blobs(self,root,forbidden=False):
  source=root/'fixture.c';binary=root/'fixture.so'
  source.write_text('extern void EVP_PKEY_get_raw_private_key(void);void fixture(void){EVP_PKEY_get_raw_private_key();}' if forbidden else 'int public_fixture(void){return 1;}')
  subprocess.run(['/usr/bin/cc','-shared','-fPIC',str(source),'-o',str(binary)],capture_output=True,check=True)
  subprocess.run(['/usr/bin/strip','--strip-unneeded',str(binary)],capture_output=True,check=True)
  return {name+'.fixture.so':binary.read_bytes() for name in policy.MODULES}
 def test_closed_package_matches_actual_stripped_bytes(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root);reports=policy.publish(root/'release',blobs)
   for name,raw in blobs.items():
    self.assertEqual((root/'release'/name).read_bytes(),raw)
    self.assertEqual(reports[name]['artifact_sha256'],hashlib.sha256(raw).hexdigest())
    self.assertFalse(reports[name]['production_ready'])
 def test_forbidden_key_export_denies_before_output(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root,True)
   with self.assertRaises(ValueError):policy.publish(root/'release',blobs)
   self.assertFalse((root/'release').exists())
 def test_missing_extra_and_source_modules_deny(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root)
   for malformed in ({**blobs,'extra.py':b'PUBLIC_FIXTURE'},{k:v for k,v in blobs.items() if not k.startswith('provider_pairs')}):
    with self.assertRaises(ValueError):policy.publish(root/'release',malformed)
   self.assertFalse((root/'release').exists())
 def test_wrong_inspection_hash_denies(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root)
   with patch.object(policy.native,'inspect_bytes',return_value=dict(no_known_forbidden_symbols=True,artifact_sha256='0'*64)):
    with self.assertRaises(ValueError):policy.publish(root/'release',blobs)
   self.assertFalse((root/'release').exists())
 def test_uninspectable_bytes_deny_before_output(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs={name+'.fixture.so':b'NOT_NATIVE_FIXTURE' for name in policy.MODULES}
   with self.assertRaises(ValueError):policy.publish(root/'release',blobs)
   self.assertFalse((root/'release').exists())
 def test_inserted_file_during_copy_denies(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root);original=Path.write_bytes
   def injected(path,raw):
    result=original(path,raw)
    if path.parent==root/'release':original(path.parent/'extra.py',b'PUBLIC_UNEXPECTED_FIXTURE')
    return result
   with patch.object(Path,'write_bytes',injected):
    with self.assertRaises(ValueError):policy.publish(root/'release',blobs)

if __name__=='__main__':unittest.main()

