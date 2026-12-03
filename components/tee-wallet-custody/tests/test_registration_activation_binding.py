"""Public data checks for the exact registration activation descriptor."""
from dataclasses import replace
import unittest

from imortal_custody.account_lifecycle_postgres import AccountLifecycleSnapshot
from imortal_custody.common import CustodyDenied
from imortal_custody.registration_activation_binding import describe_registration_activation
from imortal_custody.registration_provisioning_binding import RegistrationProvisioningBinding


class RegistrationActivationBindingTests(unittest.TestCase):
    pending = AccountLifecycleSnapshot(
        '01' * 32, 'migration_pending', 4, 3, 2, 99, None, None, None,
    )
    provisioning = RegistrationProvisioningBinding(
        'linux', 'linux-tpm', '01' * 32, '02' * 32, '03' * 32, '04' * 32,
        '05' * 32, '06' * 32, '07' * 32, '08' * 32, 3, 100, 120,
    )

    def build(self, **changes):
        return describe_registration_activation(**({
            'pending': self.pending, 'provisioning': self.provisioning,
            'provisioning_receipt_sha256': '09' * 32, 'receipt_expires_at': 115,
            'profile_commit_ref': '0a' * 32, 'membership_event_ref': '08' * 32,
            'operation_ref': '0b' * 32, 'activation_time': 105,
        } | changes))

    def test_retry_derives_identical_active_readback(self):
        plan = self.build()
        self.assertEqual(plan, self.build())
        self.assertEqual(plan.expected_pending, self.pending)
        active = plan.expected_active
        self.assertEqual((active.status, active.revision, active.authorization_epoch,
                          active.device_authorization_epoch, active.updated_at),
                         ('active', 5, 4, 3, 105))
        self.assertIsNone(active.current_operation_ref)
        self.assertIsNone(active.tombstone_ref)
        self.assertEqual(plan.challenge_ref, self.provisioning.challenge_ref)

    def test_distinct_receipt_and_operation_inputs_change_commit_reference(self):
        values = [self.build().expected_active.registration_commit_ref]
        for field in ('profile_commit_ref', 'operation_ref', 'provisioning_receipt_sha256'):
            values.append(self.build(**{field: '0c' * 32}).expected_active.registration_commit_ref)
        self.assertEqual(len(values), len(set(values)))

    def test_mismatched_account_or_membership_event_denies(self):
        for changes in (
            {'pending': replace(self.pending, account_ref='aa' * 32)},
            {'membership_event_ref': 'bb' * 32},
            {'operation_ref': self.provisioning.challenge_ref},
        ):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.build(**changes)

    def test_expired_or_reversed_time_denies(self):
        for changes in (
            {'activation_time': 115}, {'activation_time': 98}, {'receipt_expires_at': 121},
            {'pending': replace(self.pending, updated_at=106)},
        ):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.build(**changes)

    def test_stale_epoch_exhausted_revision_and_nonpending_state_deny(self):
        for pending in (
            replace(self.pending, device_authorization_epoch=3),
            replace(self.pending, revision=2**63 - 1),
            self.build().expected_active,
        ):
            with self.subTest(pending=pending), self.assertRaises(CustodyDenied):
                self.build(pending=pending)
