"""Public driver doubles for the initial-login nonce ledger candidate."""
from contextlib import contextmanager
from types import SimpleNamespace
import unittest

from imortal_custody.authentication_login_postgres import InitialLoginPostgresLedger
from imortal_custody.common import CustodyDenied


class ConnectionFixture:
    autocommit = True
    closed = False

    def __init__(self, row):
        self.info = SimpleNamespace(transaction_status=0)
        self.row = row
        self.events = []
        self.lose_acknowledgement = False

    @contextmanager
    def transaction(self):
        self.events.append('begin')
        self.info.transaction_status = 2
        try:
            yield
        finally:
            self.info.transaction_status = 0
        self.events.append('committed')
        if self.lose_acknowledgement:
            raise RuntimeError('synthetic lost acknowledgement')

    def execute(self, statement, parameters):
        self.events.append((statement, parameters))
        return self

    def fetchone(self):
        return self.row


class InitialLoginLedgerTests(unittest.TestCase):
    def consume(self, ledger):
        return ledger.consume(nonce='01' * 32, expected_transcript_digest='02' * 32)

    def test_denied_consume_is_committed_before_return(self):
        connection = ConnectionFixture(('denied',))
        ledger = InitialLoginPostgresLedger(connection=connection)
        self.assertEqual(self.consume(ledger), 'denied')
        self.assertEqual(connection.events, [
            'begin',
            ('SELECT imortal_initial_login_replay_v1.consume(%s,%s)',
             (bytes.fromhex('01' * 32), bytes.fromhex('02' * 32))),
            'committed',
        ])

    def test_lost_commit_acknowledgement_retires_adapter(self):
        connection = ConnectionFixture(('consumed',))
        connection.lose_acknowledgement = True
        ledger = InitialLoginPostgresLedger(connection=connection)
        with self.assertRaisesRegex(CustodyDenied, '^LOGIN_REPLAY_SQL_OUTCOME_UNCERTAIN_DO_NOT_RETRY$'):
            self.consume(ledger)
        self.assertEqual(connection.events[-1], 'committed')
        events = list(connection.events)
        with self.assertRaisesRegex(CustodyDenied, '^LOGIN_REPLAY_SQL_CONNECTION_UNAVAILABLE$'):
            self.consume(ledger)
        self.assertEqual(connection.events, events)

    def test_non_text_consume_result_never_reports_success(self):
        connection = ConnectionFixture((True,))
        ledger = InitialLoginPostgresLedger(connection=connection)
        with self.assertRaisesRegex(CustodyDenied, '^LOGIN_REPLAY_SQL_OUTCOME_UNCERTAIN_DO_NOT_RETRY$'):
            self.consume(ledger)
        self.assertEqual(connection.events[-1], 'committed')

    def test_ambient_transaction_never_reaches_sql(self):
        connection = ConnectionFixture(('consumed',))
        connection.info.transaction_status = 2
        ledger = InitialLoginPostgresLedger(connection=connection)
        with self.assertRaises(CustodyDenied):
            self.consume(ledger)
        self.assertEqual(connection.events, [])
