"""Mock finality/runtime test composition; not production attestation."""
import copy,unittest
from unittest.mock import Mock
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.evm_deployment import ProtectedV3DeploymentVerifier

class Tests(unittest.TestCase):
    def setUp(self):
        self.profile=dict(chain_id=8453,network_set='mainnet',factory_address='0x'+'1'*40,factory_code_hash='2'*64,wallet_release_digest='3'*64,recovery_policy_digest='4'*64)
        self.config={k:self.profile[k] for k in ('chain_id','network_set','factory_address','recovery_policy_digest')}
        self.config.update(genesis_hash='5'*64,developer_address='0x'+'6'*40,tee_signer_address='0x'+'7'*40,recovery_delay=86400,recovery_window=86400)
        self.binding=dict(profile_digest=digest(self.profile),account_ref='8'*64)
        self.evidence=dict(wallet_address='0x'+'9'*40,transaction_hash='a'*64,block_hash='b'*64,block_number=1)
        self.bundle=dict(header_rlp='0xc0',transaction={},receipt={},accounts=[])
        self.source,self.worker,self.finality=Mock(),Mock(),Mock()
        self.source.collect_public_deployment_proof.side_effect=lambda **kw:copy.deepcopy(self.bundle)
        self.worker.is_current.return_value=True;self.finality.verify_finalized_header.return_value=True
        self.worker.verify_deployment.side_effect=self.result
        self.verifier=ProtectedV3DeploymentVerifier(profile=self.profile,configuration=self.config,proof_source=self.source,worker=self.worker,finality=self.finality)
        self.authorize=Mock(return_value=None)
    @staticmethod
    def result(*,request,authorize):
        assert authorize() is True
        e=request['evidence']
        return dict(protocol='imortal-v3-deployment-worker-output-v1',request_digest=digest(request),verified=True,binding_digest=digest(request['binding']),wallet_address=e['wallet_address'],block_hash=e['block_hash'],block_number=e['block_number'],can_transact=False)
    def check(self):return self.verifier.verify_public_deployment(binding=self.binding,profile=self.profile,evidence=self.evidence,authorize=self.authorize)
    def denied(self):
        with self.assertRaisesRegex(CustodyDenied,'^PROTECTED_V3_DEPLOYMENT_DENIED$'):self.check()
    def test_none_root_callback(self):
        self.assertTrue(self.check());self.assertGreater(self.authorize.call_count,10);self.assertEqual(self.finality.verify_finalized_header.call_count,2)
    def test_timestamp_callback(self):self.authorize.return_value=123;self.assertTrue(self.check())
    def test_false_callback(self):self.authorize.return_value=False;self.denied();self.worker.verify_deployment.assert_not_called()
    def test_revoked_root(self):
        self.authorize.side_effect=RuntimeError('secret');self.denied();self.worker.verify_deployment.assert_not_called()
    def test_finality_requires_true(self):
        for v in (False,None,1):self.finality.verify_finalized_header.return_value=v;self.denied()
        self.worker.verify_deployment.assert_not_called()
    def test_finality_revocation(self):self.finality.verify_finalized_header.side_effect=[True,False];self.denied()
    def test_runtime_denial(self):self.worker.is_current.return_value=False;self.denied()
    def test_runtime_revocation(self):self.worker.is_current.side_effect=[True,True,False];self.denied()
    def test_substituted_result(self):
        for field in ('request_digest','binding_digest','wallet_address','block_hash','block_number','can_transact','verified'):
            def bad(**kw):
                r=self.result(**kw);r[field]=True if field=='can_transact' else 'wrong';return r
            self.worker.verify_deployment.side_effect=bad;self.denied()
    def test_boolean_height(self):self.evidence['block_number']=True;self.denied()
    def test_profile_change(self):self.profile['chain_id']=1;self.denied()
    def test_provider_rebinding(self):self.verifier.worker=Mock();self.denied()
    def test_method_rebinding(self):self.worker.verify_deployment=lambda **kw:True;self.denied()
    def test_snapshot_before_callbacks(self):
        def collect(**kw):
            self.binding['account_ref']='c'*64;self.evidence['wallet_address']='0x'+'d'*40;kw['binding']['account_ref']='e'*64
            return self.bundle
        self.source.collect_public_deployment_proof.side_effect=collect;self.assertTrue(self.check())
    def test_secret_input(self):self.binding['private_key']='forbidden';self.denied();self.source.collect_public_deployment_proof.assert_not_called()
    def test_bounded_proofs(self):
        for b in ({**self.bundle,'header_rlp':'0x'+'ab'*300000},{**self.bundle,'extra':{}}):self.bundle=b;self.denied()
        self.worker.verify_deployment.assert_not_called()
    def test_revocation_during_finality(self):
        def revoke(**kw):
            self.authorize.side_effect=RuntimeError('revoked')
            return True
        self.finality.verify_finalized_header.side_effect=revoke;self.denied()
        self.worker.verify_deployment.assert_not_called()
    def test_mutation_of_provider_request_denied(self):
        def bad(**kw):
            kw['request']['binding']['account_ref']='f'*64
            return self.result(**kw)
        self.worker.verify_deployment.side_effect=bad;self.denied()
    def test_rebinding_during_worker_denied(self):
        def bad(**kw):
            self.verifier.finality=Mock()
            return self.result(**kw)
        self.worker.verify_deployment.side_effect=bad;self.denied()
    def test_nested_proof_limit(self):
        nested={}
        for _ in range(30):nested={'child':nested}
        self.bundle['transaction']=nested;self.denied()
        self.finality.verify_finalized_header.assert_not_called()
    def test_extra_output(self):
        def bad(**kw):r=self.result(**kw);r['private_key']='forbidden';return r
        self.worker.verify_deployment.side_effect=bad;self.denied()
    def test_redacted_provider_error(self):self.source.collect_public_deployment_proof.side_effect=RuntimeError('secret');self.denied()

if __name__=='__main__':unittest.main()
