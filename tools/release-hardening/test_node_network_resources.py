"""Cross-platform policy checks, never public trust/service acceptance."""
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('resources',Path(__file__).with_name('prepare_node_network_resources.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_fixed_diagnostic_profile(self):self.assertTrue(m.validate_configs(dict(m.CONFIGS)))
 def test_public_dns_cannot_be_smuggled_into_profile(self):
  row=dict(m.CONFIGS);row['etc/resolv.conf']=b'nameserver 8.8.8.8\n'
  with self.assertRaises(ValueError):m.validate_configs(row)
 def test_tls_minimum_cannot_be_weakened(self):
  row=dict(m.CONFIGS);row['etc/imortal/openssl.cnf']=row['etc/imortal/openssl.cnf'].replace(b'TLSv1.2',b'TLSv1.0')
  with self.assertRaises(ValueError):m.validate_configs(row)
 def test_extra_resources_and_hostnames_fail(self):
  for key,value in [('etc/hosts',b'203.0.113.1 provider.example\n'),('etc/keys',b'SYNTHETIC')]:
   row=dict(m.CONFIGS);row[key]=value
   with self.subTest(key=key),self.assertRaises(ValueError):m.validate_configs(row)
 def trust(self):return dict(independent_anchor_policy_approved=False,revocation_monitoring_accepted=False,production_ready=False,live_signing_enabled=False,certificate_count=120,bundle_sha256='a'*64,copyright_sha256='b'*64)
 def test_unapproved_public_corpus_shape(self):self.assertTrue(m.validate_trust(self.trust()))
 def test_approval_and_integer_false_claims_fail(self):
  for value in (True,0):
   row=self.trust();row['independent_anchor_policy_approved']=value
   with self.subTest(value=value),self.assertRaises(ValueError):m.validate_trust(row)
 def test_unbounded_and_boolean_certificate_counts_fail(self):
  for value in (True,0,1025):
   row=self.trust();row['certificate_count']=value
   with self.subTest(value=value),self.assertRaises(ValueError):m.validate_trust(row)
 def test_bad_public_content_pins_fail(self):
  for value in ('invalid','a'*63,None):
   row=self.trust();row['bundle_sha256']=value
   with self.subTest(value=value),self.assertRaises(ValueError):m.validate_trust(row)
if __name__=='__main__':unittest.main()
