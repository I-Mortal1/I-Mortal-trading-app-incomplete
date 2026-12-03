"""Public driver and journal doubles for the protected activation writer."""
from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from imortal_custody.account_lifecycle_postgres import AccountLifecycleSnapshot
from imortal_custody.common import CustodyDenied
from imortal_custody.registration_activation_binding import describe_registration_activation
from imortal_custody.registration_activation_journal import (
    AnchoredRegistrationActivationJournal, RegistrationActivationIntent,
)
from imortal_custody.registration_activation_postgres import RegistrationActivationPostgresWriter
from imortal_custody.registration_provisioning_binding import RegistrationProvisioningBinding
from imortal_custody.registration_provisioning_replay import AnchoredRegistrationProvisioningReplay


class _Driver:
    def __init__(self, row, *, lose_write_ack=False):
        self.info = SimpleNamespace(transaction_status=0)
        self.transactions = []
        self.row = row
        self.lose_write_ack = lose_write_ack

    @contextmanager
    def transaction(self):
        self.transactions.append([])
        self.info.transaction_status = 2
        try:
            yield
            if self.lose_write_ack and any(
                'commit_registration_v3' in text for text, _ in self.transactions[-1]
            ):
                raise OSError('commit acknowledgement unavailable')
        finally:
            self.info.transaction_status = 0

    def execute(self, sql, params=()):
        self.transactions[-1].append((sql, params))
        return self

    def fetchone(self):
        return (2,)

    def fetchmany(self, limit):
        if limit != 2:
            raise ValueError()
        return [self.row]


class RegistrationActivationPostgresWriterTests(unittest.TestCase):
    profile = '00000000-0000-0000-0000-000000000501'
    intent = RegistrationActivationIntent(
        pending=AccountLifecycleSnapshot('01' * 32, 'migration_pending', 1, 1, 1, 90, None, None, None),
        provisioning=RegistrationProvisioningBinding(
            'linux', 'linux-tpm', '01' * 32, '02' * 32, '03' * 32, '04' * 32,
            '05' * 32, '06' * 32, '07' * 32, '08' * 32, 2, 100, 120,
        ),
        provisioning_receipt_sha256='09' * 32, receipt_expires_at=115,
        profile_commit_ref='0a' * 32, membership_event_ref='08' * 32,
        operation_ref='0b' * 32, activation_time=105, authorization_receipt_ref='0c' * 32,
    )

    def setUp(self):
        fields = {name: getattr(self.intent, name) for name in (
            'pending', 'provisioning', 'provisioning_receipt_sha256', 'receipt_expires_at',
            'profile_commit_ref', 'membership_event_ref', 'operation_ref', 'activation_time',
        )}
        self.plan = describe_registration_activation(**fields)
        self.row = tuple(bytes.fromhex(ref) for ref in (
            self.intent.operation_ref, self.plan.challenge_ref, self.intent.authorization_receipt_ref,
            self.plan.expected_active.registration_commit_ref, self.intent.membership_event_ref,
        )) + (2, 2, 2, 105)
        self.intents = object.__new__(AnchoredRegistrationActivationJournal)
        self.burns = object.__new__(AnchoredRegistrationProvisioningReplay)
        self.pending = self.enterContext(patch.object(
            AnchoredRegistrationActivationJournal, 'read_pending', return_value=self.intent,
        ))
        self.burn = self.enterContext(patch.object(
            AnchoredRegistrationProvisioningReplay, 'verify_burn_readback', return_value=True,
        ))

    def writer(self, driver, *, revalidate=lambda **_: True):
        return RegistrationActivationPostgresWriter(
            connection=driver, intents=self.intents, burns=self.burns,
            revalidate=revalidate, trusted_clock=lambda: 106,
        )

    def call(self, method):
        return method(operation_ref=self.intent.operation_ref, profile_record=self.profile, profile_revision=1)

    def test_write_readback_and_retirement(self):
        driver = _Driver(self.row)
        writer = self.writer(driver)
        self.assertEqual(self.call(writer.commit), self.plan.expected_active)
        self.assertEqual(len(driver.transactions), 2)
        sql, args = driver.transactions[0][-1]
        self.assertIn('commit_registration_v3', sql)
        self.assertEqual(args, (
            bytes.fromhex(self.intent.pending.account_ref), 1, 1, 1, 90, self.profile, 1,
            self.row[1], self.row[0], self.row[2], self.row[3], self.row[4], 2, 105, 115,
        ))
        self.assertIn('READ ONLY', driver.transactions[1][0][0])
        self.assertEqual(driver.transactions[1][-1][1], (args[0], self.row[0]))
        self.burn.assert_called_once_with(
            self.burns, challenge_ref=self.plan.challenge_ref,
            binding_sha256=self.plan.provisioning_binding_sha256,
            receipt_sha256=self.plan.provisioning_receipt_sha256, expires_at=115,
        )
        with self.assertRaisesRegex(CustodyDenied, 'WRITER_UNAVAILABLE'):
            self.call(writer.commit)

    def test_lost_acknowledgement_only_reconciles_on_fresh_writer(self):
        driver = _Driver(self.row, lose_write_ack=True)
        writer = self.writer(driver)
        with self.assertRaisesRegex(CustodyDenied, 'WRITE_DENIED_OR_UNCERTAIN'):
            self.call(writer.commit)
        with self.assertRaisesRegex(CustodyDenied, 'WRITER_UNAVAILABLE'):
            self.call(writer.reconcile)
        self.assertEqual(self.call(self.writer(driver).reconcile), self.plan.expected_active)
        self.assertEqual(sum('commit_registration_v3' in sql
                             for transaction in driver.transactions for sql, _ in transaction), 1)

    def test_missing_current_authority_and_burn_deny_before_sql(self):
        driver = _Driver(self.row)
        with self.assertRaises(CustodyDenied):
            self.call(self.writer(driver, revalidate=lambda **_: False).commit)
        self.burn.assert_not_called()
        self.burn.return_value = False
        with self.assertRaises(CustodyDenied):
            self.call(self.writer(driver).commit)
        self.assertEqual(driver.transactions, [])

    def test_mismatched_or_coercible_readback_denies(self):
        rows = (
            (bytes(32), *self.row[1:]),
            (*self.row[:5], True, *self.row[6:]),
            [*self.row],
        )
        for row in rows:
            with self.subTest(row=row), self.assertRaisesRegex(CustodyDenied, 'READBACK_DENIED'):
                self.call(self.writer(_Driver(row)).reconcile)
