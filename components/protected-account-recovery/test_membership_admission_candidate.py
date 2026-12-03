"""Fail-closed membership admission composition checks."""

import unittest
from unittest.mock import Mock, call, patch

from imortal_custody.common import CustodyDenied
import membership_admission_candidate as admission
from membership_replay import MembershipReservation


_RESERVATION = MembershipReservation('a' * 64, 'b' * 64, 150)
_DIGEST = _RESERVATION.transcript_sha256


class ReplayJournal:
    def __init__(self, *, fail_reserve=False, fail_burn=False):
        self.calls = []
        self.fail_reserve = fail_reserve
        self.fail_burn = fail_burn

    def reserve(self, reservation):
        self.calls.append(('reserve', reservation))
        if self.fail_reserve:
            raise OSError()

    def burn(self, reservation):
        self.calls.append(('burn', reservation))
        if self.fail_burn:
            raise OSError()


class MembershipAdmissionCandidateTests(unittest.TestCase):
    def setUp(self):
        self.journal = ReplayJournal()
        self.current = Mock(return_value=True)
        self.values = dict(
            raw=b'intent', expected_raw=b'intent', subject={}, plan={},
            key_record={}, expected_key_record={}, enrolled_public_spki=b'public',
            signature=b'signature', now=101, replay_journal=self.journal, is_current=self.current,
        )
        self.descriptor = patch.object(
            admission, 'describe_membership_reservation', return_value=_RESERVATION,
        )
        self.verifier = patch.object(
            admission, 'verify_membership_actor_proof', return_value=_DIGEST,
        )
        self.jit = patch.object(admission, 'require_accepted_treasury_jit_signing')
        self.describe_mock = self.descriptor.start()
        self.verifier_mock = self.verifier.start()
        self.jit_mock = self.jit.start()
        self.addCleanup(self.descriptor.stop)
        self.addCleanup(self.verifier.stop)
        self.addCleanup(self.jit.stop)

    def test_accepted_candidate_order_burns_before_native_gate(self):
        order = []
        self.describe_mock.side_effect = lambda *a, **kw: order.append('describe') or _RESERVATION
        self.current.side_effect = lambda reservation: order.append(('current', reservation)) or True
        self.journal.reserve = lambda row: order.append('reserve')
        self.verifier_mock.side_effect = lambda *a, **kw: order.append('proof') or _DIGEST
        self.journal.burn = lambda row: order.append('burn')
        self.jit_mock.side_effect = lambda: order.append('jit')
        self.assertEqual(admission.attempt_membership_admission(**self.values), _DIGEST)
        current_check = ('current', _RESERVATION)
        self.assertEqual(order, ['describe', current_check, 'reserve', 'proof', 'burn',
                                 current_check, 'jit', current_check])

    def test_invalid_proof_burns_nonce_and_denies(self):
        self.verifier_mock.side_effect = CustodyDenied('fixture')
        with self.assertRaises(CustodyDenied):
            admission.attempt_membership_admission(**self.values)
        self.assertEqual([name for name, _ in self.journal.calls], ['reserve', 'burn'])

    def test_proof_for_different_transcript_burns_nonce_and_denies_before_native_gate(self):
        for digest in ('c' * 64, 'z' * 64):
            with self.subTest(digest=digest):
                self.journal.calls.clear()
                self.verifier_mock.return_value = digest
                with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN$'):
                    admission.attempt_membership_admission(**self.values)
                self.assertEqual(self.journal.calls, [('reserve', _RESERVATION), ('burn', _RESERVATION)])
                self.jit_mock.assert_not_called()

    def test_jit_denial_occurs_after_nonce_burn(self):
        self.jit_mock.side_effect = CustodyDenied('fixture')
        with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN$'):
            admission.attempt_membership_admission(**self.values)
        self.assertEqual([name for name, _ in self.journal.calls], ['reserve', 'burn'])

    def test_reservation_failure_stops_before_proof_or_burn(self):
        self.journal.fail_reserve = True
        with self.assertRaises(CustodyDenied):
            admission.attempt_membership_admission(**self.values)
        self.verifier_mock.assert_not_called()
        self.assertEqual([name for name, _ in self.journal.calls], ['reserve'])

    def test_uncertain_burn_denies_before_native_gate(self):
        self.journal.fail_burn = True
        with self.assertRaises(CustodyDenied):
            admission.attempt_membership_admission(**self.values)
        self.jit_mock.assert_not_called()

    def test_non_boolean_or_unavailable_currentness_denies_before_reservation(self):
        self.current.side_effect = (False, 1, OSError())
        for _ in range(3):
            with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN$'):
                admission.attempt_membership_admission(**self.values)
        self.assertEqual(self.journal.calls, [])
        self.verifier_mock.assert_not_called()
        self.jit_mock.assert_not_called()

    def test_revocation_after_burn_denies_before_native_gate(self):
        self.current.side_effect = (True, False)
        with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN$'):
            admission.attempt_membership_admission(**self.values)
        self.assertEqual(self.journal.calls, [('reserve', _RESERVATION), ('burn', _RESERVATION)])
        self.assertEqual(self.current.call_args_list, [call(_RESERVATION)] * 2)
        self.jit_mock.assert_not_called()

    def test_revocation_during_native_gate_withholds_digest(self):
        self.current.side_effect = (True, True, False)
        with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN$'):
            admission.attempt_membership_admission(**self.values)
        self.assertEqual(self.journal.calls, [('reserve', _RESERVATION), ('burn', _RESERVATION)])
        self.assertEqual(self.current.call_args_list, [call(_RESERVATION)] * 3)
        self.jit_mock.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
