import importlib.util,os,stat,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('policy_audit',Path(__file__).with_name('audit-protected-policies.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_permission_restore_and_exact_bytes(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/m.NAMES[0];p.write_bytes(b'public policy');p.chmod(0)
   try:
    raw,r=m.read_owned(p);self.assertEqual(raw,b'public policy');self.assertEqual(stat.S_IMODE(p.stat().st_mode),0);self.assertTrue(r['permissions_restored_before_content_read'])
   finally:p.chmod(0o600)
 def test_open_failure_restores_permissions(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/m.NAMES[0];p.write_bytes(b'public policy');p.chmod(0)
   try:
    with patch.object(m.os,'open',side_effect=OSError('synthetic')),self.assertRaises(OSError):m.read_owned(p)
    self.assertEqual(stat.S_IMODE(p.stat().st_mode),0)
   finally:p.chmod(0o600)
 def test_unreviewed_name_and_link_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'other';p.write_text('public')
   with self.assertRaises(ValueError):m.read_owned(p)
   link=Path(d)/m.NAMES[0];link.symlink_to(p)
   with self.assertRaises(ValueError):m.read_owned(link)
 def test_existing_owner_read_mode_preserved(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/m.NAMES[0];p.write_text('public');p.chmod(0o400)
   _,r=m.read_owned(p);self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o400);self.assertFalse(r['owner_read_temporarily_added'])
if __name__=='__main__':unittest.main()
