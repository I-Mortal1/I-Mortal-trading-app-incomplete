"""Pinned-profile mutation tests; software proofs, not production attestation."""
from copy import copy
from unittest.mock import Mock
import unittest
from cryptography.hazmat.primitives.asymmetric import ed25519
import test_registration_tee as tee
from imortal_custody.common import CustodyDenied
class Tests(tee.TeeTests):
    def blocked(self):
        with self.assertRaises(CustodyDenied):self.challenge()
        self.collector.collect.assert_not_called()
    def test_workload_profile_change_denied(self):
        self.verifier.image='0'*64;self.blocked()
    def test_coordinated_channel_rebinding_denied(self):
        self.verifier.channel='0'*64;self.channel.current_spki_digest.return_value='0'*64;self.blocked()
    def test_worker_hash_change_denied(self):
        self.worker.sha='1'*64;self.blocked()
    def test_worker_path_change_denied(self):
        self.worker.path='/tmp/different-worker';self.blocked()
    def test_hardware_verifier_replacement_denied(self):
        self.verifier.hardware=copy(self.worker);self.blocked()
    def test_root_public_key_replacement_denied(self):
        self.authority.root.key=ed25519.Ed25519PrivateKey.generate().public_key();self.blocked()
    def test_bootstrap_public_key_replacement_denied(self):
        self.verifier.workload.enrollment.key=ed25519.Ed25519PrivateKey.generate().public_key();self.blocked()
    def test_enrollment_trust_model_change_denied(self):
        self.verifier.workload.enrollment.trust_model='different-trust-model';self.blocked()
    def test_quote_collector_replacement_denied(self):
        replacement=Mock();self.gate._collector=replacement
        with self.assertRaises(CustodyDenied):self.challenge()
        replacement.collect.assert_not_called()
    def test_profile_change_during_collection_denied(self):
        original=self.collect
        def changed(**kwargs):
            token=original(**kwargs);self.verifier.image='0'*64;return token
        self.collector.collect.side_effect=changed
        with self.assertRaises(CustodyDenied):self.challenge()
        self.assertEqual(self.collector.collect.call_count,1)
    def test_completed_context_cannot_follow_new_profile(self):
        operation=self.consume();self.gate.finish(operation,result_digest='2'*64)
        self.verifier.channel='0'*64;self.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):self.gate.revalidate_completed(operation,result_digest='2'*64)
    def test_new_gate_rejects_inconsistent_existing_verifier(self):
        self.verifier.image='0'*64
        with self.assertRaises(CustodyDenied):self.make_gate()
def load_tests(loader,tests,pattern):return unittest.TestSuite(Tests(name) for name in Tests.__dict__ if name.startswith('test_'))
if __name__=='__main__':unittest.main()
