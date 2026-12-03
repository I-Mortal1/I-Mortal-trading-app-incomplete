"""I_Mortal bound writer source contracts; no native/service execution."""
from pathlib import Path
import re,unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
 def setUp(self):self.text=(BASE/'broker_bound_writer.c').read_text()
 def test_one_attempt_before_any_input(self):
  self.assertLess(self.text.index('atomic_exchange_explicit'),self.text.index('if(!input'))
  self.assertIn('ATOMIC_INT_LOCK_FREE==2',self.text)
 def test_input_snapshots_before_inner_writer(self):
  for term in ('context.request.claim=*input','context.request.pipe=*input_pipe',
               'memcpy(context.request.frame,frame,size)','memcpy(context.request.policy_epoch,input_epoch,32)'):
   self.assertLess(self.text.index(term),self.text.index('return imortal_broker_atomic_write'))
 def test_binding_recomputed_at_callback(self):
  for term in ('imortal_broker_action_binding(&claim,&pipe','CRYPTO_memcmp(replay_key,context->request.replay_key,32)',
               'CRYPTO_memcmp(scope,context->request.scope,32)'):
   self.assertIn(term,self.text)
  self.assertIn('!port||',self.text)
 def test_service_request_by_value(self):
  text=(BASE/'broker_bound_writer.h').read_text()
  self.assertIn('imortal_broker_bound_reserve)(struct imortal_broker_reservation_request,',text)
  self.assertIn('context->port(context->request,deadline,context->service_context)==1',self.text)
  self.assertIn('NOT a wire format',text)
 def test_existing_writer_is_only_dispatch_path(self):
  self.assertEqual(self.text.count('imortal_broker_atomic_write('),1)
  self.assertIsNone(re.search(r'\b(?:write|read|open|connect|getenv|execve|EVP_DigestSign)\s*\(',self.text))
  self.assertNotIn('ssize_t',self.text)
 def test_no_authority_or_parity_claim(self):
  text=(BASE/'broker_bound_writer.h').read_text()
  for term in ('Public digests are never authority','No implementation or authenticated transport',
               'Inactive source composition','All five native/device/browser acceptance remains pending'):
   self.assertIn(term,text)
if __name__=='__main__':unittest.main()
