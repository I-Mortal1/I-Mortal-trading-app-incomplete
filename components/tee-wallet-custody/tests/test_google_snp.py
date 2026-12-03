"""Software quote fixtures and mocked hardware pass ONLY inside these tests.
The optional native-binary test actually runs the worker and expects rejection.
"""
import copy, hashlib, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from imortal_custody.google_snp import PinnedSnpHardwareWorker, GoogleSnpTokenVerifier
from imortal_custody.measured_workload import MeasuredWorkloadProof, SignedWorkloadEnrollment
from imortal_custody.common import CustodyDenied, digest
import test_measured_workload as fixtures


class GoogleSnpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ed25519.Ed25519PrivateKey.generate()
        cls.ak = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.channel = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def setUp(self):
        self.binding, self.hardware, self.proof = fixtures.fixture(self.root, self.ak, self.channel)
        self.current, self.now = True, 1000
        policy = {'Digest': self.binding['policy_digest'], 'WorkloadDigest': self.binding['workload_digest'], 'ChannelSPKIDigest': self.binding['channel_spki_digest']}
        self.worker = PinnedSnpHardwareWorker(executable='/tmp/unused-fixture-native-worker', executable_sha256='0'*64, policy=policy)
        enrollment = SignedWorkloadEnrollment(public_key=self.root.public_key().public_bytes_raw(), current=lambda *_: self.current)
        self.vendor = GoogleSnpTokenVerifier(hardware=self.worker, measured_workload=MeasuredWorkloadProof(enrollment=enrollment), current_trust=lambda *_: self.current, clock=lambda: self.now, policy_digest=policy['Digest'], workload_digest=policy['WorkloadDigest'], channel_spki_digest=policy['ChannelSPKIDigest'])
        self.token = {'protocol': 'imortal-google-snp-token-v1', 'report_b64': fixtures.b64(b'fixture-report'), 'workload_proof': self.proof}

    def verify(self, token=None, binding=None, now=1000, issued_at=999):
        return self.vendor.verify(token or self.token, binding or self.binding, now=now, issued_at=issued_at)

    def test_combined_verifier_checks_real_software_workload_proof(self):
        with patch.object(self.worker, 'verify', return_value=self.hardware) as native:
            result = self.verify()
        self.assertEqual(result['platform'], 'amd-sev-snp')
        self.assertEqual(result['binding_digest'], digest(self.binding))
        self.assertEqual(result['expires_at'], 1100)
        native.assert_called_once()

    def test_hardware_success_alone_never_authorizes_workload(self):
        token = copy.deepcopy(self.token); token['workload_proof']['channel_signature_b64'] = fixtures.b64(b'invalid')
        with patch.object(self.worker, 'verify', return_value=self.hardware), self.assertRaises(CustodyDenied): self.verify(token)
        with self.assertRaises(CustodyDenied): self.verify()

    def test_stale_future_wrong_policy_or_extra_claims_stop_before_native(self):
        with patch.object(self.worker, 'verify') as native:
            for now, issued in ((1000, 880), (1000, 1001), (999, 1000)):
                with self.assertRaises(CustodyDenied): self.verify(now=now, issued_at=issued)
            bad = dict(self.binding, policy_digest='f'*64)
            with self.assertRaises(CustodyDenied): self.verify(binding=bad)
            token = dict(self.token, attested=True)
            with self.assertRaises(CustodyDenied): self.verify(token)
            native.assert_not_called()

    def test_revocation_or_clock_change_after_native_blocks_workload(self):
        for change in (lambda: setattr(self, 'current', False), lambda: setattr(self, 'now', 1120), lambda: setattr(self, 'now', 999)):
            self.current, self.now = True, 1000
            def native(*args, **kwargs): change(); return self.hardware
            with patch.object(self.worker, 'verify', side_effect=native), self.assertRaises(CustodyDenied): self.verify()

    def test_native_policy_is_defensively_copied(self):
        policy = self.worker.policy; policy['Digest'] = 'e'*64
        self.assertEqual(self.worker.policy['Digest'], self.binding['policy_digest'])

    def test_executable_pin_symlink_script_and_writable_binary_are_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'worker'; path.write_bytes(b'#!/bin/sh\nexit 0\n'); path.chmod(0o500)
            worker = PinnedSnpHardwareWorker(executable=str(path), executable_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), policy={})
            with self.assertRaises(CustodyDenied): worker.verify(b'fixture-report', self.binding, now=1000)
            path.chmod(0o700); path.write_bytes(b'\x7fELFfake'); path.chmod(0o777)
            with self.assertRaises(CustodyDenied): worker.verify(b'fixture-report', self.binding, now=1000)
            link = Path(directory)/'link'; link.symlink_to(path)
            with self.assertRaises(CustodyDenied): PinnedSnpHardwareWorker(executable=str(link), executable_sha256='0'*64, policy={})

    @unittest.skipUnless(os.environ.get('IMORTAL_TEST_SNP_WORKER'), 'set IMORTAL_TEST_SNP_WORKER to the locally built Go worker')
    def test_actual_go_worker_rejects_malformed_hardware_evidence(self):
        path = Path(os.environ['IMORTAL_TEST_SNP_WORKER'])
        worker = PinnedSnpHardwareWorker(executable=str(path), executable_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), policy={})
        with self.assertRaises(CustodyDenied): worker.verify(b'fixture-report', self.binding, now=1000)

    def test_complete_hardware_policy_cannot_change_under_existing_approval(self):
        self.worker._policy['MinimumFirmwareSVN'] = 1
        with patch.object(self.worker, 'verify') as native, self.assertRaises(CustodyDenied): self.verify()
        native.assert_not_called()
