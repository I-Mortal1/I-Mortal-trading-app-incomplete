"""Local proof and currentness composition with public doubles."""
from dataclasses import replace
import hashlib
import json
from unittest import TestCase
from unittest.mock import Mock, patch

from imortal_custody import authentication_login_currentness as currentness
from imortal_custody import authentication_login_evidence as evidence
from imortal_custody import authentication_login_proof_gate as proof_gate
from imortal_custody.authentication_login_possession import CheckedInitialLoginProof
from imortal_custody.common import CustodyDenied, canonical
import test_authentication_login_currentness as receipt_fixture
import test_authentication_login_journal as journal_fixture


class LoginEvidenceTests(TestCase):
    def setUp(self):
        self.fixture = journal_fixture.LoginJournalTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.reservation = self.fixture.reserve()
        self.proof = CheckedInitialLoginProof(self.reservation.transcript_sha256,
                                             self.fixture.key['key_fingerprint'])
        self.reader = Mock(side_effect=self.receipt)

    def receipt(self, request):
        self.assertEqual(self.fixture.storage.current(self.reservation.nonce_id)['state'], 'sql-consumed')
        self.assertEqual(json.loads(request)['transcript_sha256'], self.reservation.transcript_sha256)
        self.assertNotEqual(json.loads(request)['nonce'], self.fixture.challenge['nonce'])
        return canonical({
            'protocol': 'imortal-initial-login-currentness-receipt-v1',
            'audience': 'imortal-protected-registration-issuer', 'status': 'current',
            'request_sha256': hashlib.sha256(request).hexdigest(),
            'issued_at': 1000, 'expires_at': 1010,
            'registry_signature': receipt_fixture.INVALID_SIGNATURE,
            'trust_signature': receipt_fixture.INVALID_SIGNATURE,
        })

    def check(self, **changes):
        args = {'ledger': self.fixture.ledger, 'expected_record': self.fixture.key,
                'outstanding_challenge': self.fixture.challenge, 'public_key_spki': b'public fixture',
                'signature': b'public fixture', 'registry_spki': receipt_fixture.REGISTRY,
                'trust_spki': receipt_fixture.TRUST, 'trusted_clock': lambda: 1000,
                'read_currentness_receipt': self.reader}
        return evidence.check_initial_login_evidence(**(args | changes))

    def test_checked_evidence_requires_burn_proof_then_currentness(self):
        with patch.object(proof_gate, 'check_initial_login_proof', return_value=self.proof) as verify_proof:
            with patch.object(currentness, '_verify') as verify_receipt:
                checked = self.check()
                with self.assertRaises(CustodyDenied):
                    self.check()
        self.assertEqual(checked.proof, self.proof)
        self.assertEqual(checked.currentness.transcript_sha256, self.proof.transcript_sha256)
        self.reader.assert_called_once()
        verify_proof.assert_called_once()
        self.assertEqual(verify_receipt.call_count, 2)

    def test_invalid_proof_stops_before_currentness_request(self):
        with self.assertRaises(CustodyDenied):
            self.check()
        self.reader.assert_not_called()
        self.assertEqual(self.fixture.storage.current(self.reservation.nonce_id)['state'], 'sql-consumed')

    def test_invalid_receipt_leaves_nonce_spent(self):
        with patch.object(proof_gate, 'check_initial_login_proof', return_value=self.proof):
            with self.assertRaises(CustodyDenied):
                self.check()
        self.reader.assert_called_once()
        self.assertEqual(self.fixture.storage.current(self.reservation.nonce_id)['state'], 'sql-consumed')

    def test_clock_rollback_between_proof_and_currentness_denies(self):
        ticks = iter((1000, 1001, 1000))
        with patch.object(proof_gate, 'check_initial_login_proof', return_value=self.proof):
            with self.assertRaises(CustodyDenied):
                self.check(trusted_clock=lambda: next(ticks))
        self.reader.assert_not_called()

    def test_receipt_transcript_substitution_denies_evidence(self):
        verifier = currentness.check_initial_login_currentness

        def substitute(**kwargs):
            return replace(verifier(**kwargs), transcript_sha256='ff' * 32)

        with patch.object(proof_gate, 'check_initial_login_proof', return_value=self.proof):
            with patch.object(currentness, '_verify'):
                with patch.object(evidence, 'check_initial_login_currentness', side_effect=substitute):
                    with self.assertRaises(CustodyDenied):
                        self.check()
        self.reader.assert_called_once()
