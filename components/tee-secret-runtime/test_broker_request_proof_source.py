"""I_Mortal proof composition source contracts; no native execution/authority."""
from pathlib import Path
import unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
    def setUp(self):self.source=(BASE/'broker_request_proof.c').read_text()
    def test_one_attempt_process_and_private_state(self):
        for term in ('static atomic_uint attempted','if(!attempt||attempt->used)','attempt->used=1;attempt->verified=0',
                     'ATOMIC_INT_LOCK_FREE==2','atomic_exchange_explicit(&attempted,1,memory_order_relaxed)',
                     'attempt->result.used||attempt->result.verified'):
            self.assertIn(term,self.source)
        self.assertNotIn('attempted=0',self.source)
        self.assertLess(self.source.index('atomic_exchange_explicit('),self.source.index('if(!attempt||attempt->used)'))
    def test_every_existing_authority_port_is_mandatory(self):
        for name in ('clock','current','admitted','identity','adopt','adoption_current'):
            self.assertIn('!ports.'+name,self.source)
    def test_immutable_public_snapshots_before_callbacks(self):
        self.assertLess(self.source.index('memcpy(packet,proof,proof_size)'),self.source.index('imortal_receiver_result_verify('))
        for term in ('claim=*input','root=*input_root','ports=*input_ports'):
            self.assertIn(term,self.source)
    def test_typed_claim_check_before_and_after_proof(self):
        term='imortal_broker_claimed_request_frame_check(request,frame_size,&claim.message)'
        self.assertEqual(self.source.count(term),2)
        self.assertLess(self.source.index(term),self.source.index('imortal_receiver_result_verify('))
        self.assertGreater(self.source.rindex(term),self.source.index('ports.adoption_current('))
    def test_reuses_real_verifier_and_rechecks_exact_adoption(self):
        for term in ('imortal_receiver_result_verify(&attempt->result,&claim,authorities,&root,packet,sizeof(packet)',
                     'imortal_receiver_result_challenge(&claim,authorities,packet+72,264,&challenge)',
                     'ports.adoption_current(claim,challenge,expires,ports.context)!=1'):
            self.assertIn(term,self.source)
    def test_after_adoption_rechecks_each_original_role_and_result_profile(self):
        text=self.source[self.source.index('ports.adoption_current(claim,challenge,expires'):]
        for term in ('admitted_port(root,&composed)',
                     'current_port(authorities[0],claim.message,&composed)',
                     'current_port(authorities[1],claim.message,&composed)',
                     'identity_port(claim,&composed)','clock_port(&now,&composed)'):
            self.assertIn(term,text)
            self.assertLess(text.index(term),text.index('attempt->verified=1'))
    def test_outer_budget_and_fail_closed_expiry(self):
        for term in ('CLOCK_MONOTONIC','imortal_runtime_guard_owner()','now.tv_sec<last->tv_sec',
                     'seconds>15','now>=expires','now-p->claim.message.started_at>=15'):
            self.assertIn(term,self.source)
        self.assertIn('p->observed&&now<p->last_authority',self.source)
        self.assertIn('clock_port,current_port,admitted_port,identity_port,adopt_port,&composed',self.source)
        self.assertIn('clock_port(&now,&composed)',self.source)
    def test_no_io_key_signer_or_release_api(self):
        for term in ('write(','send(','recv(','connect(','open(','getenv(','execve','sign(',
                     'refund(','reset('):self.assertNotIn(term,self.source)
        self.assertIn('point-in-time scoped proof verification ONLY',(BASE/'broker_request_proof.h').read_text())
if __name__=='__main__':unittest.main()
