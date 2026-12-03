"""I_Mortal canonical binding source contracts, not cryptographic/runtime acceptance."""
from pathlib import Path
import unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
 def setUp(self):self.text=(BASE/'broker_action_binding.c').read_text()
 def test_domains_distinct_and_explicit_lengths(self):
  for term in ('PUBLIC_MARKET_WRITE_REPLAY:V1','PUBLIC_MARKET_WRITE_SCOPE:V1',
               'sizeof(key_domain)-1','sizeof(scope_domain)-1'):
   self.assertIn(term,self.text)
 def test_scope_covers_all_fields(self):
  for term in ('claim.started_at','claim.workload','claim.peer_digest','claim.account','claim.session',
               'claim.frame_sha256','claim.request_id','claim.nonce','claim.role_bindings[0]',
               'claim.role_bindings[1]','pipe.descriptor','pipe.device','pipe.inode','pipe.owner','pipe.group',
               'memcpy(body+308,epoch,32)'):
   self.assertIn(term,self.text)
  self.assertNotIn('sizeof(claim)',self.text);self.assertIn('uint8_t body[340]',self.text)
 def test_stable_replay_identity(self):
  self.assertIn('memcpy(key_body,claim.account,32);memcpy(key_body+32,claim.request_id,16)',self.text)
  for term in ('key_body,claim.session','key_body,claim.nonce','key_body,epoch'):
   self.assertNotIn(term,self.text)
 def test_output_commits_only_after_both_hashes(self):
  self.assertGreater(self.text.index('memcpy(replay_key,key,32)'),self.text.index('!digest(scope_domain'))
  self.assertIn('(a<=b?b-a:a-b)<32',self.text)
 def test_no_io_authorization_or_private_material(self):
  for term in ('write(', 'read(', 'open(', 'connect(', 'getenv(', 'execve', 'DigestSign','reserve('):
   self.assertNotIn(term,self.text)
  text=(BASE/'broker_action_binding.h').read_text()
  for term in ('no authorization or transport','PUBLIC digests','not credentials','Not deployed'):
   self.assertIn(term,text)
if __name__=='__main__':unittest.main()
