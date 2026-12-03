"""Exercise admission with disposable SQLite and synthetic checkpoint receipts."""

import unittest
from unittest.mock import patch

import membership_admission_candidate as admission
from imortal_custody.common import CustodyDenied, canonical
from membership_replay import describe_membership_reservation
from test_membership_intent_binding import MembershipIntentTests
from test_membership_replay_sqlite_checkpoint import MembershipReplaySQLiteCheckpointTests


class MembershipAdmissionSQLiteTests(unittest.TestCase):
    open = MembershipReplaySQLiteCheckpointTests.open

    def setUp(self):
        MembershipReplaySQLiteCheckpointTests.setUp(self)
        fixture = MembershipIntentTests()
        fixture.setUp()
        plan, intent = fixture.fixture()
        intent.update(issued_at=90, expiry=150)
        key = fixture.key_record(plan, intent)
        self.binding = dict(raw=canonical(intent), expected_raw=canonical(intent),
                            subject=fixture.subject, plan=plan, key_record=key,
                            expected_key_record=key, now=101)
        self.reservation = describe_membership_reservation(**self.binding)

    def attempt(self):
        return admission.attempt_membership_admission(
            **self.binding, enrolled_public_spki=b'public fixture',
            signature=b'synthetic proof', replay_journal=self.adapter,
            is_current=lambda reservation: reservation == self.reservation,
        )

    def assert_denied(self):
        with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN$'):
            self.attempt()

    def assert_burned_after_reopen(self):
        self.journal.close()
        self.open()
        row = self.journal.current(self.reservation.nonce_id)
        self.assertEqual(row['state'], 'burned')
        self.assertEqual(row['transcript_sha256'], self.reservation.transcript_sha256)
        self.assertEqual(self.transport.head['sequence'], 2)
        with patch.object(admission, 'verify_membership_actor_proof') as proof:
            self.assert_denied()
            proof.assert_not_called()
        self.assertEqual(self.transport.head['sequence'], 2)

    def test_mismatched_digest_stays_burned_and_never_reaches_native_gate(self):
        other = '0' * 64
        self.assertNotEqual(self.reservation.transcript_sha256, other)
        with patch.object(admission, 'verify_membership_actor_proof', return_value=other), \
                patch.object(admission, 'require_accepted_treasury_jit_signing',
                             wraps=admission.require_accepted_treasury_jit_signing) as gate:
            self.assert_denied()
            gate.assert_not_called()
        self.assert_burned_after_reopen()

    def test_matching_digest_stays_burned_after_real_native_gate_denies(self):
        gate_function = admission.require_accepted_treasury_jit_signing
        with patch.object(admission, 'verify_membership_actor_proof',
                          return_value=self.reservation.transcript_sha256), \
                patch.object(admission, 'require_accepted_treasury_jit_signing',
                             wraps=gate_function) as gate:
            self.assert_denied()
            gate.assert_called_once_with()
        self.assert_burned_after_reopen()

    def test_lost_burn_acknowledgement_denies_before_native_gate(self):
        verify_calls = []

        def verify(*_args, **_kwargs):
            verify_calls.append(True)
            self.assertEqual(self.transport.head['sequence'], 1)
            return self.reservation.transcript_sha256

        def lose_burn_response(response):
            if response['payload']['operation'] == 'cas' and self.transport.head['sequence'] == 2:
                raise OSError('synthetic lost burn acknowledgement')
            return response

        self.transport.transform = lose_burn_response
        with patch.object(admission, 'verify_membership_actor_proof', side_effect=verify), \
                patch.object(admission, 'require_accepted_treasury_jit_signing',
                             wraps=admission.require_accepted_treasury_jit_signing) as gate:
            self.assert_denied()
            gate.assert_not_called()
        self.assertEqual(verify_calls, [True])
        self.transport.transform = lambda response: response
        self.assert_burned_after_reopen()
