"""I_Mortal operator builder tests; public fixtures are never signers."""
import hashlib,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import build_candidate as builder
from source_package_plan import MODULES

class Tests(unittest.TestCase):
 def test_unexpected_file_inserted_during_copy_denies_package(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root);original=Path.write_bytes
   def injected(path,data):
    result=original(path,data)
    if path.parent==root/'package':original(path.parent/'unexpected.py',b'PUBLIC_UNEXPECTED_FIXTURE')
    return result
   with patch.object(Path,'write_bytes',injected):
    with self.assertRaises(ValueError):builder.publish_native_package(root/'package',blobs)
 def blobs(self,root,forbidden=False):
  source=root/'fixture.c';library=root/'fixture.so'
  source.write_text('extern void EVP_PKEY_get_raw_private_key(void);void fixture(void){EVP_PKEY_get_raw_private_key();}' if forbidden else 'int public_fixture(void){return 1;}')
  subprocess.run(['/usr/bin/cc','-shared','-fPIC',str(source),'-o',str(library)],check=True,capture_output=True)
  subprocess.run(['/usr/bin/strip','--strip-unneeded',str(library)],check=True,capture_output=True)
  return {name+'.fixture.so':library.read_bytes() for name in MODULES}
 def test_final_stripped_package_hash_bound_without_approval(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root);reports=builder.publish_native_package(root/'package',blobs)
   self.assertEqual(set(reports),set(blobs))
   for name,data in blobs.items():
    self.assertEqual((root/'package'/name).read_bytes(),data)
    self.assertEqual(reports[name]['artifact_sha256'],hashlib.sha256(data).hexdigest())
    self.assertFalse(reports[name]['production_ready'])
 def test_forbidden_private_api_denied_before_package_creation(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root,True)
   with self.assertRaises(ValueError):builder.publish_native_package(root/'package',blobs)
   self.assertFalse((root/'package').exists())
 def test_extra_source_and_missing_module_deny(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root)
   for malformed in ({**blobs,'source.py':b'PUBLIC_FIXTURE'},{name:data for name,data in blobs.items() if not name.startswith('guarded_hsm')}):
    with self.assertRaises(ValueError):builder.publish_native_package(root/'package',malformed)
   self.assertFalse((root/'package').exists())
 def test_substituted_inspection_hash_denies_before_output(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root)
   with patch.object(builder.native_custody,'inspect_bytes',return_value=dict(no_known_forbidden_symbols=True,artifact_sha256='0'*64)):
    with self.assertRaises(ValueError):builder.publish_native_package(root/'package',blobs)
   self.assertFalse((root/'package').exists())
 def test_inspection_error_denies_before_output(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);blobs=self.blobs(root)
   with patch.object(builder.native_custody,'inspect_bytes',side_effect=ValueError('FIXTURE_INSPECTION_FAILURE')):
    with self.assertRaises(ValueError):builder.publish_native_package(root/'package',blobs)
   self.assertFalse((root/'package').exists())

if __name__=='__main__':unittest.main()
