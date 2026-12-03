"""Public in-memory lifecycle regressions for the membership replay adapter."""

from dataclasses import replace
import unittest
from unittest.mock import patch

from imortal_custody.common import CustodyDenied
from membership_replay import MembershipReservation
import membership_replay_journal as replay


_STREAM = '1' * 64
_RESERVATION = MembershipReservation('2' * 64, '3' * 64, 150)


class CheckpointDouble:
    pass


class JournalDouble:
    def __init__(self):
        self.anchor = CheckpointDouble()
        self.stream = _STREAM
        self.rows = {}
        self.writes = 0
        self.readback = lambda row: row

    def _append(self, update):
        event = update(self.rows)
        self.rows[event['request_id']] = event.copy()
        self.writes += 1
        return event

    def current(self, request_id):
        return self.readback(self.rows[request_id].copy())


class MembershipReplayJournalTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(replay, 'AuthorizationJournal', JournalDouble))
        self.enterContext(patch.object(replay, 'SignedCheckpointClient', CheckpointDouble))
        self.journal = JournalDouble()
        self.now = 100
        self.adapter = self.adapter_for_clock()

    def adapter_for_clock(self, clock=None):
        return replay.AnchoredMembershipJournal(
            journal=self.journal, expected_stream=_STREAM,
            trusted_clock=(lambda: self.now) if clock is None else clock,
        )

    def test_burn_is_one_use_after_adapter_reopens(self):
        self.assertIsNone(self.adapter.reserve(_RESERVATION))
        self.assertIsNone(self.adapter_for_clock().burn(_RESERVATION))
        for method in ('reserve', 'burn'):
            with self.subTest(method=method), self.assertRaises(CustodyDenied):
                getattr(self.adapter_for_clock(), method)(_RESERVATION)
        self.assertEqual(self.journal.writes, 2)
        self.assertEqual(self.journal.rows[_RESERVATION.nonce_id]['state'], 'burned')

    def test_same_nonce_cannot_bind_a_different_transcript_or_expiry(self):
        self.adapter.reserve(_RESERVATION)
        for changed in (replace(_RESERVATION, transcript_sha256='4' * 64),
                        replace(_RESERVATION, expires_at=151)):
            for method in ('reserve', 'burn'):
                with self.subTest(changed=changed, method=method), self.assertRaises(CustodyDenied):
                    getattr(self.adapter_for_clock(), method)(changed)
        self.assertEqual(self.journal.writes, 1)
        self.assertIsNone(self.adapter_for_clock().burn(_RESERVATION))

    def test_expired_burn_is_terminal_and_denied(self):
        self.adapter.reserve(_RESERVATION)
        self.now = _RESERVATION.expires_at
        with self.assertRaises(CustodyDenied):
            self.adapter.burn(_RESERVATION)
        self.assertEqual(self.journal.rows[_RESERVATION.nonce_id]['state'], 'burned')
        with self.assertRaises(CustodyDenied):
            self.adapter_for_clock().reserve(replace(_RESERVATION, expires_at=170))
        self.assertEqual(self.journal.writes, 2)

    def test_bad_deadline_and_descriptor_never_write(self):
        for reservation in (replace(_RESERVATION, nonce_id='bad'),
                            replace(_RESERVATION, expires_at=True),
                            replace(_RESERVATION, expires_at=100),
                            replace(_RESERVATION, expires_at=161)):
            with self.subTest(reservation=reservation), self.assertRaises(CustodyDenied):
                self.adapter_for_clock().reserve(reservation)
        self.assertEqual(self.journal.writes, 0)

    def test_wrong_stream_and_foreign_rows_never_write(self):
        self.journal.stream = '5' * 64
        with self.assertRaises(CustodyDenied):
            self.adapter_for_clock()
        self.journal.stream = _STREAM
        self.journal.rows['6' * 64] = {'state': 'issued'}
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_RESERVATION)
        self.assertEqual(self.journal.writes, 0)

    def test_uncertain_burn_retains_record_and_retires_adapter(self):
        self.adapter.reserve(_RESERVATION)
        self.journal.readback = lambda _row: None
        with self.assertRaises(CustodyDenied):
            self.adapter.burn(_RESERVATION)
        self.journal.readback = lambda row: row
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(replace(_RESERVATION, nonce_id='7' * 64))
        self.assertEqual(self.journal.rows[_RESERVATION.nonce_id]['state'], 'burned')
        self.assertEqual(self.journal.writes, 2)

    def test_clock_rollback_and_swallowed_reentry_deny(self):
        self.adapter.reserve(_RESERVATION)
        self.now -= 1
        another = replace(_RESERVATION, nonce_id='7' * 64)
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(another)

        def reenter():
            with self.assertRaises(CustodyDenied):
                reentrant.reserve(_RESERVATION)
            return 100

        reentrant = self.adapter_for_clock(reenter)
        with self.assertRaises(CustodyDenied):
            reentrant.reserve(another)
        self.assertEqual(self.journal.writes, 1)

    def test_anchor_drift_during_readback_blocks_followup_clock(self):
        calls = []
        adapter = self.adapter_for_clock(lambda: calls.append(self.now) or self.now)

        def replace_anchor(row):
            self.journal.anchor = CheckpointDouble()
            return row

        self.journal.readback = replace_anchor
        with self.assertRaises(CustodyDenied):
            adapter.reserve(_RESERVATION)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.journal.writes, 1)
