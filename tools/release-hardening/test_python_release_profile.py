import importlib.util,unittest
import runpy
from pathlib import Path
import tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('release',Path(__file__).with_name('prepare-python-release.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_cli_denies_before_argument_parsing(self):
  with patch('argparse.ArgumentParser',side_effect=AssertionError('argument parsing denied')):
   with self.assertRaisesRegex(SystemExit,'^I_Mortal_PREBUILD_SECURITY_DENIED$'):
    runpy.run_path(m.__file__,run_name='__main__')
 def test_direct_prepare_denies_before_reads_or_output(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory)
   output=root/'output'
   with patch.object(m,'regular',side_effect=AssertionError('input read denied')) as read:
    with self.assertRaisesRegex(SystemExit,'^I_Mortal_PREBUILD_SECURITY_DENIED$'):
     m.prepare(root/'absent-source',root/'absent-inventory',output)
    read.assert_not_called()
   self.assertFalse(output.exists())
 def test_required_runtime_files_retained(self):
  for name in ('bin/python3.12','lib/libpython3.12.so.1.0','lib/python3.12/ssl.py','lib/python3.12/encodings/utf_8.py','lib/python3.12/lib-dynload/_ssl.cpython-312-x86_64-linux-gnu.so','lib/python3.12/unittest/__init__.py'):
   self.assertTrue(m.selected(name),name)
 def test_fixtures_caches_installers_and_development_files_omitted(self):
  for name in ('lib/python3.12/test/certdata/key.pem','lib/python3.12/email/test/data/key.py','lib/python3.12/__pycache__/ssl.cpython-312.pyc','lib/python3.12/lib-dynload/_testcapi.cpython-312.so','lib/python3.12/ensurepip/__init__.py','lib/python3.12/site-packages/config.py','lib/python3.12/config-3.12-x86_64-linux-gnu/Makefile','bin/idle3.12','include/python3.12/Python.h'):
   self.assertFalse(m.selected(name),name)
 def test_escaping_or_ambiguous_path_rejected(self):
  for name in ('/bin/python3.12','../bin/python3.12','lib//python3.12/ssl.py','lib/../bin/python3.12','lib\\python3.12\\ssl.py'):
   with self.assertRaises(ValueError):m.selected(name)
 def test_third_party_license_retained(self):self.assertTrue(m.selected('lib/python3.12/LICENSE.txt'))
if __name__=='__main__':unittest.main()
