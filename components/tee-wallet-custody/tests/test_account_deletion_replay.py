"""Disposable SQLite replay tests with a public checkpoint double."""
from pathlib import Path
import tempfile
import unittest

from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS


class Checkpoint:
    def __init__(self):
        self.value = {'sequence': 0, 'head': GENESIS}
        self.on_commit = None
        self.acknowledge = True

    def read(self, stream):
        return dict(self.value)

    def compare_and_swap(self, stream, old, new):
        if self.value != old:
            return False
        self.value = dict(new)
        if self.on_commit is not None:
            self.on_commit()
        return self.acknowledge


class AccountDeletionReplayTests(unittest.TestCase):
    stream = '11' * 32

    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder).resolve() / 'deletion.sqlite'
        self.anchor = Checkpoint()
        self.now = 105
        self.open_journal(bootstrap=True)

    def open_journal(self, *, bootstrap=False):
        self.journal = AuthorizationJournal(self.path, stream=self.stream, anchor=self.anchor,
                                            bootstrap=bootstrap)
        self.addCleanup(self.journal.close)

    def binding(self, **changes):
        return dict(expected_stream=self.stream, challenge_ref='22' * 32,
                    intent_ref='33' * 32, authorization_receipt_ref='44' * 32,
                    issued_at=100, expires_at=160) | changes

    def burn(self, **changes):
        return self.journal.burn_account_deletion_challenge(
            **(self.binding(current_time=lambda: self.now) | changes),
        )

    def test_exact_anchored_burn_survives_reopen(self):
        event = self.burn()
        self.assertEqual(event['burned_at'], 105)
        self.assertEqual(event['intent_ref'], '33' * 32)
        self.assertNotIn('challenge_ref', event)
        self.journal.close()
        self.open_journal()
        self.assertEqual(self.journal.read_account_deletion_burn(**self.binding()), event)
        self.assertEqual(self.anchor.value['sequence'], 1)

    def test_reuse_denied_even_with_changed_correlations(self):
        self.burn()
        combinations = (
            dict(intent_ref='55' * 32, authorization_receipt_ref='66' * 32),
            dict(challenge_ref='55' * 32, authorization_receipt_ref='66' * 32),
            dict(challenge_ref='55' * 32, intent_ref='66' * 32),
        )
        for changes in combinations:
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(CustodyDenied, 'DELETION_AUTHORIZATION_ALREADY_USED'):
                    self.burn(**changes)
        self.assertEqual(self.anchor.value['sequence'], 1)

    def test_invalid_window_and_mixed_stream_deny_before_writing(self):
        for changes in (dict(expires_at=161), dict(current_time=lambda: 160),
                        dict(current_time=lambda: True), dict(expected_stream='55' * 32)):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.burn(**changes)
        self.assertEqual(self.anchor.value['sequence'], 0)
        self.journal._append(lambda _: {'request_id': '55' * 32, 'state': 'other-domain'})
        with self.assertRaisesRegex(CustodyDenied, 'DEDICATED_DELETION_REPLAY_STREAM_REQUIRED'):
            self.burn()
        self.assertEqual(self.anchor.value['sequence'], 1)

    def test_expiry_after_commit_denies_but_keeps_burn(self):
        self.anchor.on_commit = lambda: setattr(self, 'now', 160)
        with self.assertRaisesRegex(CustodyDenied, 'DELETION_REPLAY_TIME_DENIED'):
            self.burn()
        with self.assertRaisesRegex(CustodyDenied, 'DELETION_AUTHORIZATION_ALREADY_USED'):
            self.burn()
        self.assertEqual(self.anchor.value['sequence'], 1)

    def test_lost_acknowledgement_cannot_replay_after_reopen(self):
        self.anchor.acknowledge = False
        with self.assertRaisesRegex(CustodyDenied, 'JOURNAL_COMMIT_UNCERTAIN'):
            self.burn()
        self.journal.close()
        self.open_journal()
        self.anchor.acknowledge = True
        self.now = 200
        observed = self.journal.read_account_deletion_burn(**self.binding())
        self.assertEqual(observed['burned_at'], 105)
        with self.assertRaisesRegex(CustodyDenied, 'DELETION_AUTHORIZATION_ALREADY_USED'):
            self.burn()
        self.assertEqual(self.anchor.value['sequence'], 1)

    def test_readback_rejects_missing_or_substituted_request(self):
        with self.assertRaisesRegex(CustodyDenied, 'DELETION_REPLAY_READBACK_DENIED'):
            self.journal.read_account_deletion_burn(**self.binding())
        self.burn()
        for changes in (dict(challenge_ref='55' * 32), dict(intent_ref='55' * 32),
                        dict(authorization_receipt_ref='55' * 32), dict(issued_at=101),
                        dict(expires_at=159), dict(expected_stream='55' * 32)):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.journal.read_account_deletion_burn(**self.binding(**changes))
        self.assertEqual(self.anchor.value['sequence'], 1)

    def test_readback_rejects_anchor_disagreement(self):
        self.burn()
        self.anchor.value = {'sequence': 0, 'head': GENESIS}
        with self.assertRaisesRegex(CustodyDenied, 'JOURNAL_ANCHOR_MISMATCH'):
            self.journal.read_account_deletion_burn(**self.binding())

    def test_readback_rejects_extra_event_on_dedicated_stream(self):
        self.burn()
        self.journal._append(lambda _: {'request_id': '55' * 32, 'state': 'other-domain'})
        with self.assertRaisesRegex(CustodyDenied, 'DEDICATED_DELETION_REPLAY_STREAM_REQUIRED'):
            self.journal.read_account_deletion_burn(**self.binding())
