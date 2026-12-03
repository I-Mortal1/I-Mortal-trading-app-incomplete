"""Real mTLS/IPC dispatch; authority/TPM metadata remain synthetic fixtures."""
import os
import sys
import unittest
from unittest.mock import patch
import test_native_uniswap_factory as native
from imortal_custody.common import CustodyDenied
from imortal_custody.native_uniswap_worker import dispatch_native_uniswap


@unittest.skipUnless(sys.platform=='linux' and os.geteuid()!=0,'non-root Linux IPC required')
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):native.Tests.setUpClass()
    def setUp(self):
        self.f=native.Tests('test_public_proof_then_private_input_then_inactive_encrypted_staging')
        self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.f.case.send_preamble=True
        self.factory=self.f.factory()
    def dispatch(self,**changes):
        self.f.case.go.set()
        return dispatch_native_uniswap(**dict(channel=self.f.channel,factory=self.factory,
            expected_binding=self.f.case.binding,**changes))
    def test_preamble_proof_private_input_and_inactive_completion(self):
        result=self.dispatch()
        self.f.case.thread.join(timeout=5)
        self.assertTrue(result['staged']);self.assertFalse(result['activated'])
        self.assertTrue(self.f.case.result['proof_verified'])
        self.assertTrue(self.f.case.result['input_sent'])
        self.assertEqual(self.f.case.root_state(),'signed')
    def test_revoked_admission_denies_before_preamble_read_or_root(self):
        self.f.transport.approved=False
        with self.assertRaises(CustodyDenied):self.dispatch()
        self.assertNotIn(2,self.f.calls);self.assertEqual(self.f.case.root_state(),'issued')
    def test_wrong_preamble_binding_denies_before_root_or_input(self):
        self.f.case.preamble_override=dict(protocol='imortal-uniswap-attestation-request-v1',
            binding={**self.f.case.binding,'nonce':'0'*64})
        with self.assertRaises(CustodyDenied):self.dispatch()
        self.assertEqual(self.f.case.root_state(),'issued')
        self.assertNotIn('input_sent',self.f.case.result)
    def test_oversized_preamble_denies_before_body_or_root(self):
        self.f.case.preamble_size=4097
        with self.assertRaises(CustodyDenied):self.dispatch()
        self.assertEqual(self.f.case.root_state(),'issued')
        self.assertEqual(self.f.calls.count(2),1)
    def test_wrong_protocol_denies_before_root(self):
        self.f.case.preamble_override=dict(protocol='ordinary-public-ipc',binding=self.f.case.binding)
        with self.assertRaises(CustodyDenied):self.dispatch()
        self.assertEqual(self.f.case.root_state(),'issued')
    def test_revocation_during_preamble_withholds_root_and_proof(self):
        def revoke(payload):
            payload.update(protocol='imortal-native-uniswap-admission-receipt-v1')
            if 2 in self.f.calls:payload['approved']=False
        self.f.transport.payload_change=revoke
        with self.assertRaises(CustodyDenied):self.dispatch()
        self.assertEqual(self.f.case.root_state(),'issued')
        self.assertNotIn(3,self.f.calls)
        self.assertNotIn('input_sent',self.f.case.result)
    def test_closed_worker_cannot_be_reused(self):
        self.dispatch()
        with self.assertRaises(CustodyDenied):self.dispatch()
    def test_cleanup_failure_closes_channel_without_provider_error_text(self):
        self.f.case.preamble_size=4097
        with patch.object(type(self.factory),'close',side_effect=RuntimeError('synthetic-provider-private-text')):
            with self.assertRaises(CustodyDenied) as caught:self.dispatch()
        self.assertEqual(str(caught.exception),'NATIVE_UNISWAP_WORKER_DENIED_OR_UNCERTAIN')
        self.assertTrue(self.f.channel._closed)


if __name__=='__main__':unittest.main()
