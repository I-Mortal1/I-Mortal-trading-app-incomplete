"""I_Mortal exact native source revision policy; no image or key operations."""
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('I_Mortal_deadline_image',Path(__file__).with_name('refresh-authority-deadline-image.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class RevisionTests(unittest.TestCase):
 def fixture(self):
  old={n:'a'*64 for n in (*module.CHANGED,'components/public_unchanged.go')}
  new={**old,**{n:'b'*64 for n in module.CHANGED},module.ADDED:'c'*64}
  return old,new
 def test_exact_changes_and_one_addition(self):
  old,new=self.fixture();result=module.validate_revision(old,new)
  self.assertEqual(set(result),set(module.CHANGED)|{module.ADDED})
 def test_missing_changes_and_unchanged_requalification_denied(self):
  for name in module.CHANGED:
   old,new=self.fixture();new[name]=old[name]
   with self.subTest(name=name),self.assertRaises(ValueError):module.validate_revision(old,new)
 def test_missing_or_extra_addition_denied(self):
  old,new=self.fixture();del new[module.ADDED]
  with self.assertRaises(ValueError):module.validate_revision(old,new)
  old,new=self.fixture();new['components/unreviewed.go']='d'*64
  with self.assertRaises(ValueError):module.validate_revision(old,new)
 def test_unrelated_changed_source_denied(self):
  old,new=self.fixture();new['components/public_unchanged.go']='d'*64
  with self.assertRaises(ValueError):module.validate_revision(old,new)
 def test_added_file_cannot_replace_previous_source(self):
  old,new=self.fixture();old[module.ADDED]='a'*64
  with self.assertRaises(ValueError):module.validate_revision(old,new)
 def test_missing_previous_source_binding_denied(self):
  old,new=self.fixture();del old[module.CHANGED[0]]
  with self.assertRaises(ValueError):module.validate_revision(old,new)
 def test_malformed_maps_and_hashes_denied(self):
  for value in (None,[],{},True):
   old,new=self.fixture()
   with self.assertRaises(ValueError):module.validate_revision(value,new)
  for value in (None,True,'a'*63,'A'*64):
   old,new=self.fixture();new[module.ADDED]=value
   with self.assertRaises(ValueError):module.validate_revision(old,new)
if __name__=='__main__':unittest.main()
