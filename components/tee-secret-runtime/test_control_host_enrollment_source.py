"""I_Mortal unselected enrollment composition contracts; no native execution."""
from pathlib import Path
import re,unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
 def setUp(self):self.text=(BASE/'control_host_v2_enrollment_candidate.c').read_text()
 def test_one_attempt_before_output_access(self):
  self.assertLess(self.text.index('atomic_exchange_explicit'),self.text.index('if(!out)'))
  self.assertIn('ATOMIC_INT_LOCK_FREE==2',self.text)
 def test_capture_transfers_no_callback_pointers(self):
  header=(BASE/'control_host_enrollment_provider.h').read_text()
  body=header.split('struct I_Mortal_control_enrollment_snapshot {',1)[1].split('};',1)[0]
  self.assertNotIn('(*',body);self.assertNotIn('void *',body)
  self.assertEqual(len(re.findall(r'^int I_Mortal_control_enrollment_',header,re.M)),12)
  self.assertIn('NO implementation/default',header)
 def test_fixed_typed_provider_ports(self):
  for term in ('.configuration_current=I_Mortal_control_enrollment_configuration',
               '.current=I_Mortal_control_enrollment_current',
               '.retire=I_Mortal_control_enrollment_retire',
               '.principal_current=I_Mortal_control_enrollment_principal_current',
               '.publisher_current=I_Mortal_control_enrollment_publisher_current',
               'I_Mortal_control_enrollment_adoption_current,context'):
   self.assertIn(term,self.text)
 def test_full_shape_and_time_before_publication(self):
  for term in ('const int descriptors[]={3,4,5,6,7,9,10}',
               'snapshot.root.role!=IMORTAL_ROOT_NATIVE_CONTROL','snapshot.total_ms<250',
               '!nonzero(snapshot.configuration_sha256)','!nonzero(snapshot.policy_binding)',
               'imortal_receiver_root_policy_check(&layout)',
               'memcmp(policy,snapshot.policy_binding,32)','now.tv_sec<last->tv_sec'):
   self.assertLess(self.text.index(term),self.text.index('*out=admission'))
 def test_owned_denial_cleanup_not_gated_by_currentness(self):
  tail=self.text.split('deny:',1)[1]
  self.assertIn('I_Mortal_control_enrollment_retire(policy,context)',tail)
  self.assertNotIn('fresh(',tail);self.assertNotIn('enrollment_current(',tail)
  self.assertIn('memset(out,0,sizeof(*out))',tail)
 def test_no_dynamic_authority_or_key_loading(self):
  for term in ('__attribute__((weak))','dlsym','getenv(','execve','socket(','connect(',
               'fopen(','read(','EVP_DigestSign','control_host_v2_fixture_adapter'):
   self.assertNotIn(term,self.text)
  self.assertIn('UNSELECTED composition candidate',self.text)
if __name__=='__main__':unittest.main()
