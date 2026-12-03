"""Check proof-gate ordering using public ledger and verifier doubles."""
from unittest import TestCase
from unittest.mock import Mock, patch

from imortal_custody import authentication_login_proof_gate as gate
from imortal_custody.authentication_login_possession import CheckedInitialLoginProof
from imortal_custody.authentication_login_replay import describe_initial_login_reservation
from imortal_custody.common import CustodyDenied
import test_authentication_login_journal


class InitialLoginProofGateTests(TestCase):
    def setUp(self):
        self.fixture = test_authentication_login_journal.LoginJournalTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.reservation = describe_initial_login_reservation(
            key_record=self.fixture.key, outstanding_challenge=self.fixture.challenge,
            now=self.fixture.now,
        )

    def check(self, clock):
        return gate.consume_and_check_initial_login(
            ledger=self.fixture.ledger, expected_record=self.fixture.key,
            outstanding_challenge=self.fixture.challenge, public_key_spki=b'public fixture',
            signature=b'public fixture', trusted_clock=clock,
        )

    def test_completed_burn_precedes_proof_and_only_returns_checked_metadata(self):
        self.fixture.reserve()
        proof = CheckedInitialLoginProof(self.reservation.transcript_sha256,
                                         self.fixture.key['key_fingerprint'])

        def verify(**_arguments):
            self.assertEqual(self.fixture.storage.current(self.reservation.nonce_id)['state'], 'sql-consumed')
            return proof

        with patch.object(gate, 'check_initial_login_proof', side_effect=verify) as verifier:
            self.assertIs(self.check(lambda: self.fixture.now), proof)
            with self.assertRaises(CustodyDenied):
                self.check(lambda: self.fixture.now)
        self.assertEqual(verifier.call_count, 1)

    def test_invalid_proof_does_not_restore_nonce(self):
        self.fixture.reserve()
        with self.assertRaises(CustodyDenied):
            self.check(lambda: self.fixture.now)
        self.assertEqual(self.fixture.storage.current(self.reservation.nonce_id)['state'], 'sql-consumed')
        self.assertEqual(self.fixture.events.count('sql-consume'), 1)

    def test_expiry_during_verification_denies_checked_metadata(self):
        self.fixture.reserve()
        proof = CheckedInitialLoginProof(self.reservation.transcript_sha256,
                                         self.fixture.key['key_fingerprint'])
        reads = iter((self.fixture.now, self.reservation.expires_at))
        with patch.object(gate, 'check_initial_login_proof', return_value=proof):
            with self.assertRaises(CustodyDenied):
                self.check(lambda: next(reads))
        self.assertEqual(self.fixture.storage.current(self.reservation.nonce_id)['state'], 'sql-consumed')

    def test_checkpoint_denial_stops_before_clock_or_proof(self):
        self.fixture.reserve()
        self.fixture.accept_cas = False
        clock = Mock(return_value=self.fixture.now)
        with patch.object(gate, 'check_initial_login_proof') as verifier:
            with self.assertRaises(CustodyDenied):
                self.check(clock)
            clock.assert_not_called()
            verifier.assert_not_called()
        self.assertNotIn('sql-consume', self.fixture.events)
