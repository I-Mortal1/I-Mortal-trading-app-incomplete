"""Deletion writer checks with disposable SQLite and protected service doubles."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient
from imortal_custody.account_lifecycle_postgres import AccountDeletionPostgresWriter, AccountLifecyclePostgresReader
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS
import test_account_lifecycle_postgres as lifecycle_fixtures


class WriteDriver(lifecycle_fixtures.Driver):
    def fetchone(self):
        return (5,)


class AccountDeletionPostgresWriterTests(unittest.TestCase):
    stream = 'ab' * 32

    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        anchor = object.__new__(SignedCheckpointClient)
        self.checkpoint = {'sequence': 0, 'head': GENESIS}
        self.enterContext(patch.object(SignedCheckpointClient, 'read', lambda *_: dict(self.checkpoint)))
        self.enterContext(patch.object(SignedCheckpointClient, 'compare_and_swap', lambda _, stream, old, new:
                                       self.advance(stream, old, new)))
        self.journal = AuthorizationJournal(Path(folder).resolve() / 'burn.sqlite', stream=self.stream,
                                            anchor=anchor, bootstrap=True)
        self.addCleanup(self.journal.close)
        self.args = lifecycle_fixtures.AccountDeletionWritePlanTests().fixture() | {'authorization_expires_at': 140}
        self.driver = WriteDriver([])
        self.reader = AccountLifecyclePostgresReader(connection=lifecycle_fixtures.Driver([]))
        self.readback = self.enterContext(patch.object(AccountLifecyclePostgresReader, 'read_deletion'))
        self.revalidations = []

    def advance(self, stream, old, new):
        self.assertEqual(stream, self.stream)
        self.assertEqual(old, self.checkpoint)
        self.checkpoint = dict(new)
        return True

    def revalidate(self, **context):
        self.revalidations.append(context)
        return True

    def writer(self, **changes):
        ports = dict(connection=self.driver, reader=self.reader, journal=self.journal,
                     replay_stream=self.stream, revalidate=self.revalidate, trusted_clock=lambda: 102)
        return AccountDeletionPostgresWriter(**(ports | changes))

    def writes(self):
        return [params for sql, params in self.driver.calls if 'begin_deletion_v3' in sql]

    def test_exact_burn_and_write_precede_independent_readback(self):
        writer = self.writer()
        pending = writer.start(**self.args)
        self.assertEqual(self.checkpoint['sequence'], 1)
        self.assertEqual(pending.status, 'deletion_pending')
        self.assertEqual(self.writes(), [
            (bytes.fromhex('11' * 32), 4, 3, 2, bytes.fromhex(self.args['request_ref']),
             bytes.fromhex(pending.current_operation_ref), bytes.fromhex('66' * 32), 102),
        ])
        self.assertEqual([row['expires_at'] for row in self.revalidations], [140, 140, 140])
        self.readback.assert_called_once_with(self.reader, expected=pending, request_ref=self.args['request_ref'],
                                              authorization_receipt_ref='66' * 32, final_readback_ref=None)
        with self.assertRaisesRegex(CustodyDenied, 'ACCOUNT_DELETION_WRITER_UNAVAILABLE'):
            writer.start(**self.args)

    def test_denial_or_expiry_before_burn_has_no_effect(self):
        for port in (dict(revalidate=lambda **_: False), dict(trusted_clock=lambda: 140)):
            with self.subTest(port=port), self.assertRaises(CustodyDenied):
                self.writer(**port).start(**self.args)
        self.assertEqual(self.checkpoint['sequence'], 0)
        self.assertEqual(self.driver.calls, [])
        self.readback.assert_not_called()

    def test_denial_after_burn_prevents_sql_effect_and_keeps_request_spent(self):
        results = iter((True, False))
        with self.assertRaises(CustodyDenied):
            self.writer(revalidate=lambda **_: next(results)).start(**self.args)
        self.assertEqual(self.checkpoint['sequence'], 1)
        self.assertEqual(self.writes(), [])
        self.readback.assert_not_called()
        with self.assertRaises(CustodyDenied):
            self.writer().start(**self.args)
        self.assertEqual(self.writes(), [])

    def test_uncertain_commit_cannot_retry(self):
        self.driver.commit_fails = True
        with self.assertRaisesRegex(CustodyDenied, 'ACCOUNT_DELETION_START_DENIED_OR_UNCERTAIN'):
            self.writer().start(**self.args)
        self.assertEqual(len(self.writes()), 1)
        self.readback.assert_not_called()
        self.driver.commit_fails = False
        with self.assertRaises(CustodyDenied):
            self.writer().start(**self.args)
        self.assertEqual(len(self.writes()), 1)

    def test_readback_denial_withholds_pending_success(self):
        self.readback.side_effect = CustodyDenied('ACCOUNT_DELETION_READ_DENIED')
        with self.assertRaisesRegex(CustodyDenied, 'ACCOUNT_DELETION_START_DENIED_OR_UNCERTAIN'):
            self.writer().start(**self.args)
        self.assertEqual(self.checkpoint['sequence'], 1)
        self.assertEqual(len(self.writes()), 1)
        self.readback.assert_called_once()
