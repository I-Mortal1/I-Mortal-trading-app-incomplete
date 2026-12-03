"""Actual compiler/nm through mandatory assembler copy gate; no key execution."""
import hashlib,importlib.util,subprocess,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('project_custody',Path(__file__).with_name('harden-project.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ROOT=Path(__file__).resolve().parents[2]

class Tests(unittest.TestCase):
 def test_actual_legacy_object_denied_before_destination_write(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);obj=root/'legacy.o';base=ROOT/'components/tee-secret-runtime'
   subprocess.run(['/usr/bin/cc','-I'+str(base),'-c',str(base/'ed25519_core.c'),'-o',str(obj)],check=True,capture_output=True)
   raw=obj.read_bytes();target=root/'output/legacy.so'
   with self.assertRaises(ValueError):m.copy_verified(root,'reviewed-legacy',target,hashlib.sha256(raw).hexdigest(),lambda *_:raw)
   self.assertFalse(target.exists());self.assertFalse(target.parent.exists())
 def test_non_native_extension_bytes_cannot_be_copied(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);raw=b'not native';target=root/'output/extension.so'
   with self.assertRaises(ValueError):m.copy_verified(root,'fixture',target,hashlib.sha256(raw).hexdigest(),lambda *_:raw)
   self.assertFalse(target.exists())
 def test_actual_public_object_report_bound_to_copied_bytes(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);source=root/'fixture.c';obj=root/'fixture.o';source.write_text('int public_fixture(void){return 1;}')
   subprocess.run(['/usr/bin/cc','-c',str(source),'-o',str(obj)],check=True,capture_output=True)
   raw=obj.read_bytes();digest=hashlib.sha256(raw).hexdigest();target=root/'output/fixture.so';reports={}
   self.assertEqual(m.copy_verified(root,'fixture',target,digest,lambda *_:raw,reports),digest)
   self.assertEqual(target.read_bytes(),raw);self.assertEqual(reports['fixture']['artifact_sha256'],digest)
   self.assertFalse(reports['fixture']['production_ready'])
 def test_renamed_elf_still_inspected(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);source=root/'fixture.c';obj=root/'fixture.o'
   source.write_text('extern void EVP_PKEY_get_raw_private_key(void);void fixture(void){EVP_PKEY_get_raw_private_key();}')
   subprocess.run(['/usr/bin/cc','-c',str(source),'-o',str(obj)],check=True,capture_output=True)
   raw=obj.read_bytes();target=root/'output/renamed.dll'
   with self.assertRaises(ValueError):m.copy_verified(root,'fixture',target,hashlib.sha256(raw).hexdigest(),lambda *_:raw)
   self.assertFalse(target.exists())

if __name__=='__main__':unittest.main()
