"""Exercise real SQLite writer contention with synthetic checkpoint responses."""

from concurrent.futures import Future
from threading import Event, Thread

import test_zk_jit_replay_sqlite as fixture


class ZkJitReplayContentionTests(fixture.ZkJitReplaySQLiteTests):
    def check_contention(self, competing_arguments):
        holding_transaction = Event()
        release_writer = Event()
        outcome = Future()

        def first_writer():
            clock_reads = 0

            def clock():
                nonlocal clock_reads
                clock_reads += 1
                if clock_reads == 2:
                    if not journal.db.in_transaction:
                        raise AssertionError('first writer does not own a transaction')
                    holding_transaction.set()
                    if not release_writer.wait(5):
                        raise TimeoutError('first writer was not released')
                return 100

            try:
                anchor = fixture.checkpoint.SignedCheckpointClient(
                    transport=self.transport, public_key=bytes(32), clock=lambda: 100,
                )
                journal = fixture.AuthorizationJournal(self.path, stream=fixture._STREAM, anchor=anchor)
                try:
                    candidate = fixture.ZkJitReplayCandidate(
                        journal=journal, expected_stream=fixture._STREAM, clock=clock,
                    )
                    result = candidate.burn(*fixture.statements())
                finally:
                    journal.close()
            except Exception as error:
                outcome.set_exception(error)
            else:
                outcome.set_result(result)

        self.journal.db.execute('PRAGMA busy_timeout = 75')
        thread = Thread(target=first_writer)
        thread.start()
        try:
            self.assertTrue(holding_transaction.wait(5))
            before = len(self.transport.calls)
            statements = []
            self.journal.db.set_trace_callback(statements.append)
            try:
                self.assert_denied(self.replay, competing_arguments)
            finally:
                self.journal.db.set_trace_callback(None)
            self.assertEqual(statements, ['PRAGMA journal_mode', 'PRAGMA synchronous', 'BEGIN IMMEDIATE'])
            self.assertEqual(len(self.transport.calls), before)
            self.assertFalse(self.journal.db.in_transaction)
            self.assert_rows(0)
        finally:
            release_writer.set()
            thread.join(6)
            self.assertFalse(thread.is_alive())

        self.assertIsNone(outcome.result(timeout=0))
        self.assert_denied(self.replay, competing_arguments)
        self.assert_rows(1)
        self.assertIsNone(self.replay.burn(*fixture.statements(nonce='d', nullifier='c')))
        self.assert_rows(2)

    def test_same_nonce_under_writer_contention(self):
        self.check_contention(fixture.statements(nullifier='c'))

    def test_same_nullifier_under_writer_contention(self):
        self.check_contention(fixture.statements(nonce='d'))
