"""I_Mortal metadata-only guest probe safety fixtures, not a live guest audit."""
import builtins,importlib.util,json,os,stat,tempfile,unittest
from pathlib import Path
from unittest import mock
spec=importlib.util.spec_from_file_location('probe',Path(__file__).with_name('guest-credential-metadata-probe.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class ProbeTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve();(self.root/'root').mkdir();(self.root/'home'/'fixture_user').mkdir(parents=True)
 def cache(self,profile='gcloud',name='credentials.db'):
  p=self.root/'home'/'fixture_user'/'.config'/profile/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'PUBLIC-TEST-SENTINEL-NOT-REAL-CREDENTIALS');return p
 def test_absence_never_becomes_acceptance(self):
  d=m._scan(self.root);self.assertFalse(d['known_cache_indicator_present']);self.assertFalse(d['guest_credential_absence_verified']);self.assertFalse(d['production_ready']);self.assertFalse(d['mfa_verified'])
 def test_presence_without_contents_or_usernames(self):
  self.cache();self.cache('imortal-gcloud','application_default_credentials.json');d=m._scan(self.root);self.assertTrue(d['known_cache_indicator_present']);text=json.dumps(d);self.assertNotIn('SENTINEL',text);self.assertNotIn('fixture_user',text);self.assertNotIn(str(self.root),text);self.assertEqual(sum(x['present']for x in d['profiles'].values()),2)
 def test_no_file_content_or_environment_api(self):
  self.cache()
  with mock.patch.object(builtins,'open',side_effect=AssertionError('content read')),mock.patch.object(Path,'read_bytes',side_effect=AssertionError('content read')),mock.patch.object(Path,'read_text',side_effect=AssertionError('content read')),mock.patch.object(os,'getenv',side_effect=AssertionError('environment read')):
   self.assertTrue(m._scan(self.root)['known_cache_indicator_present'])
 def test_directory_instead_of_cache_is_unknown(self):
  p=self.cache();p.unlink();p.mkdir();self.assertGreater(m._scan(self.root)['inaccessible_or_ambiguous_locations'],0)
 def test_permission_denied_is_unknown(self):
  original=Path.lstat;target=self.root/'root'
  def denied(path,*args,**kwargs):
   if path==target:raise PermissionError('must not return error contents')
   return original(path,*args,**kwargs)
  with mock.patch.object(Path,'lstat',denied):
   d=m._scan(self.root);self.assertGreater(d['inaccessible_or_ambiguous_locations'],0);self.assertNotIn('must not return',json.dumps(d))
 def test_symlink_metadata_not_followed(self):
  target=self.root/'home'/'fixture_user';original=Path.lstat;calls=[]
  def linked(path,*args,**kwargs):
   calls.append(path)
   if path==target:return os.stat_result((stat.S_IFLNK|0o777,0,0,1,0,0,0,0,0,0))
   return original(path,*args,**kwargs)
  with mock.patch.object(Path,'lstat',linked):
   d=m._scan(self.root);self.assertGreater(d['inaccessible_or_ambiguous_locations'],0);self.assertFalse(any(p.is_relative_to(target/'.config')for p in calls))
 def test_bounded_home_scan(self):
  for n in range(65):(self.root/'home'/('u'+str(n))).mkdir()
  d=m._scan(self.root);self.assertTrue(d['home_scan_capped']);self.assertTrue(d['home_coverage_unknown']);self.assertLessEqual(d['home_candidates_considered'],65)
 def test_unusual_name_not_returned(self):
  (self.root/'home'/'unusual name').mkdir();d=m._scan(self.root);self.assertTrue(d['home_coverage_unknown']);self.assertNotIn('unusual name',json.dumps(d))
 def test_missing_home_root_is_not_full_coverage(self):
  (self.root/'home'/'fixture_user').rmdir();(self.root/'home').rmdir();d=m._scan(self.root);self.assertFalse(d['nonstandard_homes_and_config_paths_inspected']);self.assertFalse(d['guest_credential_absence_verified'])
if __name__=='__main__':unittest.main()
