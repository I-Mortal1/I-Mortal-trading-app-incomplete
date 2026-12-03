"""I_Mortal operator-only output confinement tests; no build or signer fixtures."""
import importlib.util,tempfile,unittest
from pathlib import Path
from unittest import mock
spec=importlib.util.spec_from_file_location('I_Mortal_replay_output',Path(__file__).with_name('assemble_replay_go_closure.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)

class OutputTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
  self.root=Path(self.temp.name).resolve();(self.root/'artifacts').mkdir()
  patch=mock.patch.object(module,'ROOT',self.root);patch.start();self.addCleanup(patch.stop)
 def test_fresh_output_does_not_create_directory(self):
  path=module.output_directory('artifacts/I_Mortal-fresh-review')
  self.assertEqual(path,self.root/'artifacts/I_Mortal-fresh-review');self.assertFalse(path.exists())
 def test_existing_directory_preserved(self):
  path=self.root/'artifacts/I_Mortal-existing';path.mkdir();(path/'public.txt').write_text('preserve')
  with self.assertRaises(ValueError):module.output_directory('artifacts/I_Mortal-existing')
  self.assertEqual((path/'public.txt').read_text(),'preserve')
 def test_existing_file_preserved(self):
  path=self.root/'artifacts/I_Mortal-existing';path.write_text('preserve')
  with self.assertRaises(ValueError):module.output_directory('artifacts/I_Mortal-existing')
  self.assertEqual(path.read_text(),'preserve')
 def test_invalid_or_nested_outputs_rejected(self):
  for value in (None,True,0,Path('artifacts/I_Mortal-no'),'',
    '/tmp/I_Mortal-out','C:/I_Mortal-out','artifacts\\I_Mortal-out','elsewhere/I_Mortal-out',
    'artifacts/../I_Mortal-out','artifacts/I_Mortal-out/nested','artifacts//I_Mortal-out',
    'artifacts/./I_Mortal-out','artifacts/.env','artifacts/I_Mortal-a\n',
    'artifacts/I_Mortal-'+'a'*101,'artifacts/I_Mortal-'):
   with self.subTest(value=value),self.assertRaises(ValueError):module.output_directory(value)
 def test_linked_output_rejected_without_creation(self):
  # Portable policy test; not native symlink/device acceptance on other OSes.
  with mock.patch.object(Path,'is_symlink',return_value=True):
   with self.assertRaises(ValueError):module.output_directory('artifacts/I_Mortal-link')
  self.assertEqual(list((self.root/'artifacts').iterdir()),[])
 def test_noncanonical_parent_rejected(self):
  with mock.patch.object(Path,'resolve',return_value=self.root/'outside'):
   with self.assertRaises(ValueError):module.output_directory('artifacts/I_Mortal-fresh')

if __name__=='__main__':unittest.main()
