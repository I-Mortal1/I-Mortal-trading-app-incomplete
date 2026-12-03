import copy,datetime,importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('review',Path(__file__).with_name('review-python-runtime-version.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def setUp(self):
  self.policy=dict(scope='operator-review-policy-only-not-production-authorization',minimum_version='3.12.16',reviewed_date='2026-10-28',review_valid_until='2026-11-04')
  self.candidate=dict(scope='relocated-interpreter-local-review-only',isolated_relocation_smoke=dict(version='3.12.3 (fixture)'))
  self.day=datetime.date(2026,10,28)
 def test_old_runtime_blocks(self):
  r=m.review(self.candidate,self.policy,self.day);self.assertFalse(r['security_version_meets_floor']);self.assertIn('INTERPRETER_BELOW_REVIEWED_SECURITY_BASELINE',r['blocking_reasons'])
 def test_new_version_cannot_self_approve(self):
  self.candidate['isolated_relocation_smoke']['version']='3.12.16 (fixture)'
  for key in ('source_build_provenance_verified','current_security_patch_review_complete','system_libraries_bundled','transitive_closure_verified','production_vm_compatibility_verified'):self.candidate[key]=True
  r=m.review(self.candidate,self.policy,self.day);self.assertTrue(r['security_version_meets_floor']);self.assertFalse(r['release_approved']);self.assertEqual(len(r['blocking_reasons']),1)
 def test_expired_and_future_dated_review_denied(self):
  for day in (datetime.date(2026,10,27),datetime.date(2026,11,4)):
   self.assertIn('SECURITY_REVIEW_OUTSIDE_VALIDITY_WINDOW',m.review(self.candidate,self.policy,day)['blocking_reasons'])
 def test_non_exact_or_unsupported_versions_rejected(self):
  for text in ('3.12.16rc1','3.13.16','3.12.016','3.12','3.12.16+patched','3.12.16\n',True):
   with self.assertRaises(ValueError):m.version(text)
 def test_unbounded_review_denied(self):
  for end in ('2027-01-01','2026-10-28','2026-10-27'):
   self.policy['review_valid_until']=end
   with self.assertRaises(ValueError):m.review(self.candidate,self.policy,self.day)
 def test_truthy_string_does_not_prove_provenance(self):
  self.candidate['source_build_provenance_verified']='true'
  self.assertIn('SOURCE_BUILD_PROVENANCE_VERIFIED_REQUIRED',m.review(self.candidate,self.policy,self.day)['blocking_reasons'])
 def test_source_and_policy_not_mutated(self):
  a=copy.deepcopy(self.candidate);b=copy.deepcopy(self.policy);m.review(a,b,self.day)
  self.assertEqual(a,self.candidate);self.assertEqual(b,self.policy)
if __name__=='__main__':unittest.main()
