"""Exercise registry-backed admission with a disposable anchored replay journal."""

import json
import unittest
from unittest.mock import Mock, patch

from imortal_custody.common import CustodyDenied, canonical
import membership_admission_candidate as admission
from membership_enrolled_admission import attempt_enrolled_membership_admission
from membership_replay import describe_membership_reservation
from test_membership_intent_binding import MembershipIntentTests
from test_membership_replay_sqlite_checkpoint import MembershipReplaySQLiteCheckpointTests


class MembershipEnrolledAdmissionTests(unittest.TestCase):
    open = MembershipReplaySQLiteCheckpointTests.open

    def setUp(self):
        MembershipReplaySQLiteCheckpointTests.setUp(self)
        fixture = MembershipIntentTests()
        fixture.setUp()
        args = fixture.actor_proof_fixture()
        self.key = args['key_record']
        self.spki = args['enrolled_public_spki']
        raw = canonical({**json.loads(args['raw']), 'issued_at': 90, 'expiry': 150})
        self.binding = dict(raw=raw, expected_raw=raw, subject=args['subject'], plan=args['plan'])
        self.reservation = describe_membership_reservation(
            **self.binding, key_record=self.key, expected_key_record=self.key, now=100,
        )
        self.row = dict(key_record=self.key, public_spki=self.spki, status='active',
                        issued_at=90, expires_at=145)
        self.read = Mock(return_value=self.row)
        self.clock = Mock(return_value=100)
        self.signature = args['signature']

    def deny(self):
        with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN$'):
            attempt_enrolled_membership_admission(
                **self.binding, signature=self.signature, replay_journal=self.adapter,
                read_enrollment=self.read, trusted_clock=self.clock,
            )

    def assert_burn(self):
        self.journal.close()
        self.open()
        row = self.journal.current(self.reservation.nonce_id)
        self.assertEqual(row['state'], 'burned')
        self.assertEqual(row['transcript_sha256'], self.reservation.transcript_sha256)
        self.assertEqual(self.transport.head['sequence'], 2)

    def test_registry_supplies_the_proof_key_before_native_denial(self):
        with patch.object(admission, 'verify_membership_actor_proof',
                          return_value=self.reservation.transcript_sha256) as proof, \
                patch.object(admission, 'require_accepted_treasury_jit_signing',
                             wraps=admission.require_accepted_treasury_jit_signing) as gate:
            self.deny()
            proof.assert_called_once()
            self.assertEqual(proof.call_args.kwargs['enrolled_public_spki'], self.spki)
            self.assertEqual(proof.call_args.kwargs['expected_key_record'], self.key)
            gate.assert_called_once_with()
        self.assertEqual(self.read.call_count, 3)
        self.assert_burn()

    def test_revoked_registry_record_denies_before_reserve_or_proof(self):
        self.read.return_value = {**self.row, 'status': 'revoked'}
        with patch.object(admission, 'verify_membership_actor_proof') as proof:
            self.deny()
            proof.assert_not_called()
        self.assertEqual(self.transport.head['sequence'], 0)

    def test_registry_drift_after_proof_denies_before_gate_and_stays_burned(self):
        replacement = {**self.row, 'key_record': {**self.key, 'provenance_digest': 'e' * 64}}
        self.read.side_effect = (self.row, self.row, replacement)
        with patch.object(admission, 'verify_membership_actor_proof',
                          return_value=self.reservation.transcript_sha256), \
                patch.object(admission, 'require_accepted_treasury_jit_signing',
                             wraps=admission.require_accepted_treasury_jit_signing) as gate:
            self.deny()
            gate.assert_not_called()
        self.assert_burn()

    def test_clock_rollback_across_registry_reads_denies_before_reserve(self):
        self.clock.side_effect = (100, 100, 100, 99)
        with patch.object(admission, 'verify_membership_actor_proof') as proof:
            self.deny()
            proof.assert_not_called()
        self.assertEqual(self.transport.head['sequence'], 0)
