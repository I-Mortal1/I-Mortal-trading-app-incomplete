"""Synthetic activation intents with disposable SQLite and a checkpoint double."""
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient
from imortal_custody.account_lifecycle_postgres import AccountLifecycleSnapshot
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.registration_activation_journal import (
    AnchoredRegistrationActivationJournal, RegistrationActivationIntent,
)
from imortal_custody.registration_provisioning_binding import RegistrationProvisioningBinding


class RegistrationActivationJournalTests(unittest.TestCase):
    stream = '11' * 32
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
        self.head = {'sequence': 0, 'head': GENESIS}
        self.cas_attempts = 0
        self.lose_ack = False
        self.checkpoint = object.__new__(SignedCheckpointClient)
        folder = self.enterContext(tempfile.TemporaryDirectory(prefix='imortal-activation-journal-'))
        self.path = Path(folder).resolve() / 'activation.sqlite'
        self.enterContext(patch.object(SignedCheckpointClient, 'read', lambda _, stream: self.read(stream)))
        self.enterContext(patch.object(
            SignedCheckpointClient, 'compare_and_swap',
            lambda _, stream, expected, new: self.cas(stream, expected, new),
        ))
        self.store = self.open_store(bootstrap=True)

    def open_store(self, *, bootstrap=False):
        journal = AuthorizationJournal(self.path, stream=self.stream, anchor=self.checkpoint, bootstrap=bootstrap)
        self.addCleanup(journal.close)
        return AnchoredRegistrationActivationJournal(journal=journal, expected_stream=self.stream)

    def read(self, stream):
        self.assertEqual(stream, self.stream)
        return dict(self.head)

    def cas(self, stream, expected, new):
        self.assertEqual(stream, self.stream)
        self.cas_attempts += 1
        if expected != self.head:
            return False
        self.head = dict(new)
        return not self.lose_ack

    def test_restart_and_identical_retry_reuse_original_record(self):
        self.assertEqual(self.store.record_pending(intent=self.intent), self.intent)
        reopened = self.open_store()
        self.assertEqual(reopened.read_pending(operation_ref=self.intent.operation_ref), self.intent)
        self.assertEqual(reopened.record_pending(intent=self.intent), self.intent)
        self.assertEqual(self.cas_attempts, 1)

    def test_conflicting_intent_for_same_operation_denies(self):
        self.store.record_pending(intent=self.intent)
        with self.assertRaisesRegex(CustodyDenied, 'INTENT_DENIED_OR_UNCERTAIN'):
            self.store.record_pending(intent=replace(self.intent, profile_commit_ref='21' * 32))
        self.assertEqual(self.cas_attempts, 1)
        self.assertEqual(self.open_store().read_pending(operation_ref=self.intent.operation_ref), self.intent)

    def test_different_operation_cannot_reuse_challenge_or_authorization(self):
        self.store.record_pending(intent=self.intent)
        challenge_only = replace(self.intent, operation_ref='22' * 32, authorization_receipt_ref='23' * 32)
        authority_only = replace(self.intent, operation_ref='24' * 32,
                                 provisioning=replace(self.intent.provisioning, challenge_ref='25' * 32))
        for intent in (challenge_only, authority_only):
            with self.subTest(operation_ref=intent.operation_ref), self.assertRaises(CustodyDenied):
                self.open_store().record_pending(intent=intent)
        self.assertEqual(self.cas_attempts, 1)

    def test_lost_acknowledgement_denies_until_new_lease_reads_back_commit(self):
        self.lose_ack = True
        with self.assertRaisesRegex(CustodyDenied, 'INTENT_DENIED_OR_UNCERTAIN'):
            self.store.record_pending(intent=self.intent)
        with self.assertRaisesRegex(CustodyDenied, 'JOURNAL_UNAVAILABLE'):
            self.store.read_pending(operation_ref=self.intent.operation_ref)
        self.assertEqual(self.open_store().read_pending(operation_ref=self.intent.operation_ref), self.intent)
        self.assertEqual(self.cas_attempts, 1)
