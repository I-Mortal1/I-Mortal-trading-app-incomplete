"""Disposable SQLite regressions using a checkpoint read/CAS double."""

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS
from membership_replay import MembershipReservation
import membership_replay_journal as replay


_STREAM = 'a' * 64
_REQUEST = MembershipReservation('b' * 64, 'c' * 64, 150)


class CheckpointDouble:
    def __init__(self):
        self.checkpoint = {'sequence': 0, 'head': GENESIS}
        self.lose_acknowledgement = False

    def read(self, stream):
        if stream != _STREAM:
            raise AssertionError('unexpected stream')
        return self.checkpoint.copy()

    def compare_and_swap(self, stream, expected, new):
        if self.read(stream) != expected or new['sequence'] != expected['sequence'] + 1:
            return False
        self.checkpoint = new.copy()
        if self.lose_acknowledgement:
            raise OSError('simulated lost acknowledgement')
        return True


class MembershipReplaySQLiteTests(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(scratch) / 'membership.sqlite3'
        self.enterContext(patch.object(replay, 'SignedCheckpointClient', CheckpointDouble))
        self.anchor = CheckpointDouble()
        self.now = 100
        self.open(bootstrap=True)

    def open(self, *, bootstrap=False):
        journal = AuthorizationJournal(
            self.path, stream=_STREAM, anchor=self.anchor, bootstrap=bootstrap,
        )
        self.addCleanup(journal.close)
        self.journal = journal
        self.adapter = replay.AnchoredMembershipJournal(
            journal=journal, expected_stream=_STREAM, trusted_clock=lambda: self.now,
        )

    def read_state(self):
        return AuthorizationJournal.current(self.journal, _REQUEST.nonce_id)['state']

    def test_reserve_burn_and_replay_across_reopen(self):
        self.adapter.reserve(_REQUEST)
        self.journal.close()
        self.open()
        self.assertEqual(self.read_state(), 'reserved')
        self.adapter.burn(_REQUEST)
        self.journal.close()
        self.open()
        self.assertEqual(self.read_state(), 'burned')
        with self.assertRaises(CustodyDenied):
            self.adapter.burn(_REQUEST)
        self.assertEqual(self.anchor.checkpoint['sequence'], 2)

    def test_mismatched_transcript_rolls_back_transaction(self):
        self.adapter.reserve(_REQUEST)
        with self.assertRaises(CustodyDenied):
            self.adapter.burn(replace(_REQUEST, transcript_sha256='d' * 64))
        self.assertFalse(self.journal.db.in_transaction)
        self.assertEqual(self.read_state(), 'reserved')
        self.assertEqual(self.anchor.checkpoint['sequence'], 1)

    def test_expired_burn_is_persisted_but_denied(self):
        self.adapter.reserve(_REQUEST)
        self.now = _REQUEST.expires_at
        with self.assertRaises(CustodyDenied):
            self.adapter.burn(_REQUEST)
        self.journal.close()
        self.open()
        self.assertEqual(self.read_state(), 'burned')
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(replace(_REQUEST, expires_at=160))

    def test_lost_cas_acknowledgement_cannot_resurrect_nonce(self):
        self.adapter.reserve(_REQUEST)
        self.anchor.lose_acknowledgement = True
        with self.assertRaises(CustodyDenied):
            self.adapter.burn(_REQUEST)
        self.anchor.lose_acknowledgement = False
        self.journal.close()
        self.open()
        self.assertEqual(self.read_state(), 'burned')
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)
        self.assertEqual(self.anchor.checkpoint['sequence'], 2)

    def test_local_rollback_is_detected_against_checkpoint(self):
        self.adapter.reserve(_REQUEST)
        self.adapter.burn(_REQUEST)
        self.journal.db.execute('DELETE FROM events WHERE seq = 2')
        self.journal.close()
        with self.assertRaisesRegex(CustodyDenied, '^JOURNAL_ANCHOR_MISMATCH$'):
            self.open()

    def test_disabled_sqlite_durability_denies_before_checkpoint_advance(self):
        self.journal.db.execute('PRAGMA synchronous=NORMAL')
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)
        self.assertEqual(self.anchor.checkpoint['sequence'], 0)
        self.assertEqual(self.journal.db.execute('SELECT count(*) FROM events').fetchone(), (0,))
