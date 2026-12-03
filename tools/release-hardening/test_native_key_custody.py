import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('custody',Path(__file__).with_name('native_key_custody.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
 def test_stripped_shared_library_dynamic_symbols_checked(self):
  for forbidden in (False,True):
   with self.subTest(forbidden=forbidden),tempfile.TemporaryDirectory() as d:
    root=Path(d);source=root/'fixture.c';library=root/'fixture.so'
    source.write_text('extern void EVP_PKEY_get_raw_private_key(void);void fixture(void){EVP_PKEY_get_raw_private_key();}' if forbidden else 'int public_fixture(void){return 1;}')
    subprocess.run(['/usr/bin/cc','-shared','-fPIC',str(source),'-o',str(library)],check=True,capture_output=True)
    subprocess.run(['/usr/bin/strip','--strip-unneeded',str(library)],check=True,capture_output=True)
    report=m.audit(library);self.assertEqual(report['symbol_table'],'dynamic-only')
    self.assertEqual(report['no_known_forbidden_symbols'],not forbidden)
    self.assertFalse(report['hardware_non_exportability_proven']);self.assertFalse(report['production_ready'])
 def object(self, root, symbol=None):
  source=root/'fixture.c';obj=root/'fixture.o'
  source.write_text('int public_fixture(void){return 1;}\n' if symbol is None else
   'extern void '+symbol+'(void);void fixture(void){'+symbol+'();}\n')
  subprocess.run(['/usr/bin/cc','-c',str(source),'-o',str(obj)],check=True,capture_output=True)
  return obj
 def test_known_private_api_classes_rejected(self):
  for code,names in m.FORBIDDEN.items():
   for symbol in names:
    with self.subTest(symbol=symbol),tempfile.TemporaryDirectory() as d:
     report=m.audit(self.object(Path(d),symbol));self.assertIn(code,report['violations'])
     self.assertFalse(report['no_known_forbidden_symbols']);self.assertFalse(report['production_ready'])
 def test_no_known_symbols_is_never_hardware_acceptance(self):
  with tempfile.TemporaryDirectory() as d:
   report=m.audit(self.object(Path(d)));self.assertTrue(report['no_known_forbidden_symbols'])
   for field in ('hardware_non_exportability_proven','complete_dependency_closure_accepted','production_ready','live_signing_enabled'):
    self.assertFalse(report[field])
 def test_archive_member_with_private_api_denies(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);obj=self.object(root,'EVP_PKEY_get_raw_private_key');archive=root/'fixture.a'
   subprocess.run(['/usr/bin/ar','rcsD',str(archive),str(obj)],check=True,capture_output=True)
   self.assertEqual(m.audit(archive)['violations'],['RAW_PRIVATE_EXPORT_API'])
 def test_non_native_or_truncated_artifact_denies(self):
  for raw in (b'',b'not an object',b'\x7fELF',b'!<arch>\n'):
   with self.subTest(size=len(raw)),self.assertRaises(ValueError):m.inspect_bytes(raw)
 def test_symlink_denies(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);obj=self.object(root);link=root/'alias';link.symlink_to(obj)
   with self.assertRaises(OSError):m.audit(link)
 def test_hardlink_denies(self):
  import os
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);obj=self.object(root);os.link(obj,root/'alias')
   with self.assertRaises(ValueError):m.audit(obj)

if __name__=='__main__':unittest.main()
