"""Exercise the guarded writer against a durable, disposable SQLite journal."""
from unittest import TestCase
from unittest.mock import patch

from imortal_custody import authentication_login_currentness as currentness
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.journal import AuthorizationJournal
import test_authentication_login_guarded_persistence as writer_fixture
import test_authentication_login_journal as journal_fixture


class GuardedJournalTests(TestCase):
    def setUp(self):
        self.write = writer_fixture.GuardedPersistenceTests()
        self.writer, _ = self.write.make_writer(sql=False)
        self.local = journal_fixture.LoginJournalTests()
        self.addCleanup(self.local.doCleanups)
        self.local.setUp()
        self.writer.journal = self.local.storage
        self.session_ref = self.write.state.binding.session_ref

    def reopen(self):
        self.local.storage.close()
        storage = AuthorizationJournal(self.local.path, stream=self.local.stream, anchor=self.local.checkpoint)
        self.addCleanup(storage.close)
        return storage

    def test_guarded_write_is_readable_after_reopen_at_current_checkpoint(self):
        with patch.object(currentness, '_verify'):
            result = self.write.save(self.writer)
        self.assertFalse(result['session_issued'])
        self.assertFalse(result['can_transact'])
        event = self.reopen().current(self.session_ref)
        self.assertEqual(event, {'request_id': self.session_ref, 'state': 'login-session', 'revision': 1,
                                 'operation_id': self.write.operation['request_id'],
                                 'envelope': {'public_fixture': 'sealed'}})
        self.writer.authority.finish.assert_called_once_with(
            {'request_id': self.write.operation['request_id']}, result_digest=digest(event),
        )
        self.assertEqual(self.local.head['sequence'], 1)

    def test_revocation_inside_journal_append_leaves_no_record_on_reopen(self):
        reader = self.write.fixture.reader

        def read(request):
            changes = {'status': 'revoked'} if reader.call_count == 4 else {}
            return self.write.fixture.receipt(request, **changes)

        reader.side_effect = read
        with patch.object(currentness, '_verify'), self.assertRaises(CustodyDenied):
            self.write.save(self.writer)
        self.assertEqual(reader.call_count, 4)
        self.assertIsNone(self.reopen().current(self.session_ref))
        self.assertEqual(self.local.head['sequence'], 0)
        self.writer.authority.finish.assert_called_once_with({'request_id': self.write.operation['request_id']})

    def test_unacknowledged_checkpoint_denies_write_and_reopen(self):
        self.local.accept_cas = False
        with patch.object(currentness, '_verify'), self.assertRaises(CustodyDenied):
            self.write.save(self.writer)
        self.assertEqual(self.local.head['sequence'], 0)
        self.writer.authority.finish.assert_called_once_with({'request_id': self.write.operation['request_id']})
        with self.assertRaisesRegex(CustodyDenied, '^JOURNAL_ANCHOR_MISMATCH$'):
            self.reopen()
