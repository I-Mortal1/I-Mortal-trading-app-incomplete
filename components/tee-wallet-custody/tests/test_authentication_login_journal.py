"""Disposable SQLite and public checkpoint doubles for the login ledger."""
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient
from imortal_custody.authentication_login_journal import AnchoredInitialLoginJournal
from imortal_custody.authentication_login_ledger import InitialLoginReplayLedger
from imortal_custody.authentication_login_postgres import InitialLoginPostgresLedger
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS


class SqlFixture:
    autocommit = True
    closed = False

    def __init__(self, events):
        self.info = SimpleNamespace(transaction_status=0)
        self.events = events

    @contextmanager
    def transaction(self):
        yield
        self.events.append('sql-commit')

    def execute(self, statement, parameters):
        self.events.append('sql-reserve' if '.reserve(' in statement else 'sql-consume')
        self.row = (True,) if '.reserve(' in statement else ('consumed',)
        return self

    def fetchone(self):
        return self.row


class LoginJournalTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.now = 1000
        self.accept_cas = True
        self.stream = 'a1' * 32
        self.head = {'sequence': 0, 'head': GENESIS}
        self.temp = tempfile.TemporaryDirectory(prefix='imortal-login-journal-')
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name).resolve() / 'journal.sqlite'
        def read(client, stream):
            self.assertIs(client, self.checkpoint)
            self.assertEqual(stream, self.stream)
            return dict(self.head)

        def compare(client, stream, expected, new):
            self.assertIs(client, self.checkpoint)
            self.assertEqual(stream, self.stream)
            if not self.accept_cas or expected != self.head:
                return False
            self.head = dict(new)
            self.events.append('anchor-' + str(new['sequence']))
            return True

        # Replace checkpoint reads and writes with an in-memory head shared by
        # both SQLite copies. Signature verification and enrollment are outside this fixture.
        self.checkpoint = object.__new__(SignedCheckpointClient)
        for name, method in (('read', read), ('compare_and_swap', compare)):
            replacement = patch.object(SignedCheckpointClient, name, method)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.storage = AuthorizationJournal(self.path, stream=self.stream,
                                            anchor=self.checkpoint, bootstrap=True)
        self.addCleanup(self.storage.close)
        self.journal = AnchoredInitialLoginJournal(journal=self.storage,
                                                   expected_stream=self.stream,
                                                   trusted_clock=lambda: self.now)
        adapter = InitialLoginPostgresLedger(connection=SqlFixture(self.events))
        self.ledger = InitialLoginReplayLedger(sql=adapter, journal=self.journal)
        self.key = {
            'protocol': 'imortal-authentication-key-record-v1', 'role': 'account_authentication',
            'platform': 'linux', 'account_ref': '01' * 32, 'device_ref': '02' * 32,
            'registration_ref': '03' * 32, 'key_fingerprint': '04' * 32,
            'original_anchor_fingerprint': '05' * 32, 'other_role_fingerprints': ['06' * 32],
            'immutable_key_version_ref': '07' * 32, 'provenance_digest': '08' * 32,
            'policy_digest': '09' * 32, 'enrollment_operation_ref': '0a' * 32, 'authority_epoch': 1,
        }
        self.challenge = {
            'protocol': 'imortal-authentication-initial-login-challenge-v1',
            'audience': 'imortal-protected-registration-issuer',
            'subject': {'account_ref': self.key['account_ref'], 'device_ref': self.key['device_ref'],
                        'session_ref': '0b' * 32, 'grant_ref': '0c' * 32},
            'challenge_ref': '0d' * 32, 'nonce': '0e' * 32, 'policy_digest': self.key['policy_digest'],
            'workload_digest': '0f' * 32, 'credential_revision': 1, 'device_revision': 1,
            'registry_revision': 1, 'authorization_epoch': 1, 'authority_epoch': 1,
            'policy_revision': 1, 'grant_revision': 1, 'issued_at': self.now, 'expires_at': self.now + 30,
        }

    def reserve(self):
        return self.ledger.reserve(key_record=self.key, outstanding_challenge=self.challenge, now=self.now)

    def consume(self, reservation):
        return self.ledger.consume(reservation=reservation, nonce=self.challenge['nonce'])

    def test_journal_burn_precedes_sql_consume_and_is_terminal(self):
        reservation = self.reserve()
        self.assertEqual(self.consume(reservation), 'consumed')
        self.assertEqual(self.events, ['anchor-1', 'sql-reserve', 'sql-commit', 'anchor-2',
                                       'anchor-3', 'sql-consume', 'sql-commit', 'anchor-4'])
        with self.assertRaises(CustodyDenied):
            self.consume(reservation)
        self.assertEqual(self.events.count('sql-consume'), 1)

    def test_uncertain_external_checkpoint_never_reaches_consume_sql(self):
        reservation = self.reserve()
        self.accept_cas = False
        with self.assertRaises(CustodyDenied):
            self.consume(reservation)
        self.assertNotIn('sql-consume', self.events)
        self.accept_cas = True
        with self.assertRaises(CustodyDenied):
            self.consume(reservation)
        self.assertNotIn('sql-consume', self.events)

    def test_changed_transcript_cannot_burn_the_original_reservation(self):
        reservation = self.reserve()
        wrong = replace(reservation, transcript_sha256='99' * 32)
        with self.assertRaises(CustodyDenied):
            self.consume(wrong)
        self.assertNotIn('sql-consume', self.events)
        self.assertEqual(self.storage.current(reservation.nonce_id)['state'], 'published')

    def test_prior_database_copy_is_denied_by_advanced_checkpoint(self):
        reservation = self.reserve()
        restored = self.path.with_name('restored.sqlite')
        with closing(sqlite3.connect(restored)) as backup:
            self.storage.db.backup(backup)
        restored.chmod(0o600)
        self.assertEqual(self.consume(reservation), 'consumed')
        with self.assertRaisesRegex(CustodyDenied, '^JOURNAL_ANCHOR_MISMATCH$'):
            AuthorizationJournal(restored, stream=self.stream, anchor=self.checkpoint)

    def test_no_automatic_enrollment_of_another_stream(self):
        with self.assertRaisesRegex(CustodyDenied, '^INITIAL_LOGIN_ANCHORED_JOURNAL_REQUIRED$'):
            AnchoredInitialLoginJournal(journal=self.storage, expected_stream='b2' * 32,
                                        trusted_clock=lambda: self.now)
        self.assertEqual(self.events, [])
