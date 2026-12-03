"""Compose the replay ledger with a disposable PostgreSQL and SQLite pair."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from imortal_custody.authentication_login_ledger import InitialLoginReplayLedger
from imortal_custody.authentication_login_postgres import InitialLoginPostgresLedger
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal
from test_authentication_login_journal import LoginJournalTests


def verify_dual_store_replay(*, writer, observer):
    """Use separately admitted fixture connections; the caller owns both."""
    schema = 'imortal_initial_login_replay_v1'

    def persisted(reservation):
        return observer.execute(
            f'SELECT transcript_digest, consumed FROM {schema}.reservations WHERE nonce_id = %s',
            (bytes.fromhex(reservation.nonce_id),),
        ).fetchone()

    @contextmanager
    def case(nonce):
        fixture = LoginJournalTests()
        try:
            fixture.setUp()
            fixture.now = observer.execute(
                'SELECT floor(extract(epoch FROM clock_timestamp()))::bigint',
            ).fetchone()[0]
            fixture.challenge.update(nonce=nonce, issued_at=fixture.now, expires_at=fixture.now + 60)
            fixture.ledger = InitialLoginReplayLedger(
                sql=InitialLoginPostgresLedger(connection=writer), journal=fixture.journal,
            )
            yield fixture
        finally:
            if not fixture.doCleanups():
                raise RuntimeError('DUAL_STORE_FIXTURE_CLEANUP_FAILED')

    with case('91' * 32) as fixture:
        reservation = fixture.reserve()
        expected_digest = bytes.fromhex(reservation.transcript_sha256)
        fixture.assertEqual(persisted(reservation), (expected_digest, False))
        fixture.assertEqual(fixture.consume(reservation), 'consumed')
        fixture.assertEqual(persisted(reservation), (expected_digest, True))
        fixture.assertEqual(fixture.storage.current(reservation.nonce_id)['state'], 'sql-consumed')
        with fixture.assertRaises(CustodyDenied):
            fixture.consume(reservation)
        fixture.assertEqual(persisted(reservation), (expected_digest, True))

    with case('92' * 32) as fixture:
        reservation = fixture.reserve()
        expected_digest = bytes.fromhex(reservation.transcript_sha256)
        fixture.accept_cas = False
        with fixture.assertRaises(CustodyDenied):
            fixture.consume(reservation)
        fixture.assertEqual(persisted(reservation), (expected_digest, False))
        fixture.accept_cas = True
        with fixture.assertRaises(CustodyDenied):
            fixture.consume(reservation)
        fixture.assertEqual(persisted(reservation), (expected_digest, False))

    with case('93' * 32) as fixture:
        reservation = fixture.reserve()
        expected_digest = bytes.fromhex(reservation.transcript_sha256)
        restored = Path(fixture.temp.name).resolve() / 'restored.sqlite'
        with closing(sqlite3.connect(restored)) as backup:
            fixture.storage.db.backup(backup)
        restored.chmod(0o600)
        fixture.assertEqual(fixture.consume(reservation), 'consumed')
        with fixture.assertRaisesRegex(CustodyDenied, '^JOURNAL_ANCHOR_MISMATCH$'):
            AuthorizationJournal(restored, stream=fixture.stream, anchor=fixture.checkpoint)
        fixture.assertEqual(persisted(reservation), (expected_digest, True))

    return 3
