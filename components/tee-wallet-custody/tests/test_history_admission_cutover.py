"""Public-data replay cutover tests over separate disposable journals."""

from copy import deepcopy
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_history_chunk_records import CALLER, SCOPE, STREAM, Checkpoint
from test_history_request_admission import NONCE, OTHER_NONCE
from imortal_custody.common import CustodyDenied
from imortal_custody.history_admission_cutover import AnchoredHistoryAdmissionCutover
from imortal_custody.history_admission_fence import fence_history_admission
from imortal_custody.history_request_admission import AnchoredHistoryRequestAdmission
from imortal_custody.journal import AuthorizationJournal


OLD, NEW = '8' * 64, '9' * 64
DENIED = '^PROTECTED_HISTORY_CUTOVER_DENIED_OR_UNCERTAIN$'
FENCE_DENIED = '^PROTECTED_HISTORY_RETIREMENT_DENIED_OR_UNCERTAIN$'


class SelectionCheckpoint(Checkpoint):
    def __init__(self, stream):
        super().__init__()
        self.stream = stream
        self.after_append = lambda: None

    def read(self, stream):
        assert stream == self.stream
        return super().read(STREAM)

    def compare_and_swap(self, stream, previous, following):
        assert stream == self.stream
        result = super().compare_and_swap(STREAM, previous, following)
        if result:
            self.after_append()
        return result


class HistoryAdmissionCutoverTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory(prefix='history-cutover-')))
        self.old_anchor, self.new_anchor = SelectionCheckpoint(OLD), SelectionCheckpoint(NEW)
        self.seconds = 100
        self.open_journals(bootstrap=True)
        self.selected = dict(generation=1, activeStream=OLD, retired=[])
        self.retired_checkpoint = None

    def open_journals(self, *, bootstrap=False):
        self.old = AuthorizationJournal(self.directory / 'old.sqlite', stream=OLD, anchor=self.old_anchor,
                                       bootstrap=bootstrap)
        self.addCleanup(self.old.close)
        self.new = AuthorizationJournal(self.directory / 'new.sqlite', stream=NEW, anchor=self.new_anchor,
                                       bootstrap=bootstrap)
        self.addCleanup(self.new.close)

    def reopen(self):
        self.old.close()
        self.new.close()
        self.open_journals()

    def clock(self):
        return self.seconds

    def verify(self, binding):
        return dict(bindingDigest=binding, issuedAt=98, expiresAt=130)

    def read_selection(self):
        return deepcopy(self.selected)

    def choose_new(self):
        if self.retired_checkpoint is None:
            sequence, head = self.old_anchor.current['sequence'], self.old_anchor.current['head']
            self.retired_checkpoint = fence_history_admission(
                self.old, stream=OLD, next_stream=NEW, expected_sequence=sequence, expected_head=head,
                authorize=lambda _: True,
            )
        self.selected = dict(generation=2, activeStream=NEW, retired=[self.retired_checkpoint])

    def candidate(self, *, selection=None, retired=None, active=None):
        selection = self.selected if selection is None else selection
        if active is None:
            active = self.old if selection['activeStream'] == OLD else self.new
        if retired is None:
            retired = (self.old,) if active is self.new else ()
        return AnchoredHistoryAdmissionCutover(selection=selection, read_selection=self.read_selection,
                                               active=active, retired=retired, verify=self.verify,
                                               clock=self.clock, max_events=1)

    def admit(self, port, nonce=NONCE):
        return port.authorize_request(CALLER, scope=SCOPE, operation='read-manifest',
                                      nonce=nonce, request_digest='a' * 64)

    def fence(self, *, next_stream=NEW, authorize=None, **changes):
        state = self.old_anchor.current
        args = dict(stream=OLD, next_stream=next_stream, expected_sequence=state['sequence'],
                    expected_head=state['head'], authorize=authorize or (lambda _: True))
        return fence_history_admission(self.old, **(args | changes))

    def old_admission(self):
        return AnchoredHistoryRequestAdmission(journal=self.old, expected_stream=OLD, verify=self.verify,
                                               clock=self.clock, max_events=16)

    def test_rollover_preserves_spent_nonce_and_admits_fresh_nonce_after_reopen(self):
        self.assertTrue(self.admit(self.candidate()))
        self.choose_new()
        self.reopen()
        active = self.candidate()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(active)
        self.assertTrue(self.admit(active, OTHER_NONCE))
        self.reopen()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(self.candidate(), OTHER_NONCE)
        self.assertEqual(self.new_anchor.current['sequence'], 1)

    def test_previous_writer_with_old_selection_denies_before_any_new_burn(self):
        old = self.candidate()
        self.choose_new()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(old)
        self.assertEqual(self.old_anchor.current['sequence'], 1)

    def test_omitted_retired_journal_and_duplicate_stream_are_denied(self):
        self.choose_new()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.candidate(retired=())
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.candidate(retired=(self.new,))

    def test_stale_retired_checkpoint_denies_before_active_burn(self):
        self.choose_new()
        self.old_anchor.current['head'] = 'f' * 64
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(self.candidate(), OTHER_NONCE)
        self.assertEqual(self.new_anchor.current['sequence'], 0)

    def test_retired_stream_changes_during_active_commit_withholds_admission(self):
        self.choose_new()
        self.new_anchor.after_append = lambda: self.old_anchor.current.update(head='f' * 64)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(self.candidate())
        self.assertEqual(self.new_anchor.current['sequence'], 1)

    def test_selection_replacement_after_burn_withholds_admission(self):
        self.choose_new()
        self.new_anchor.after_append = lambda: setattr(
            self, 'selected', dict(generation=1, activeStream=OLD, retired=[]),
        )
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(self.candidate())
        self.assertEqual(self.new_anchor.current['sequence'], 1)
        self.choose_new()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(self.candidate())

    def test_clock_rollback_below_retired_history_denies_new_stream(self):
        self.assertTrue(self.admit(self.candidate()))
        self.choose_new()
        self.seconds = 99
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(self.candidate(), OTHER_NONCE)
        self.assertEqual(self.new_anchor.current['sequence'], 0)

    def test_retirement_blocks_direct_old_burn_after_reopen(self):
        self.assertTrue(self.admit(self.old_admission()))
        checkpoint = self.fence()
        self.reopen()
        with self.assertRaises(CustodyDenied):
            self.admit(self.old_admission(), OTHER_NONCE)
        self.assertEqual(self.old_anchor.current['sequence'], checkpoint['sequence'])

    def test_unfenced_but_current_checkpoint_cannot_authorize_cutover(self):
        self.assertTrue(self.admit(self.old_admission()))
        self.selected = dict(generation=2, activeStream=NEW, retired=[dict(stream=OLD, **self.old_anchor.current)])
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(self.candidate(), OTHER_NONCE)
        self.assertEqual(self.new_anchor.current['sequence'], 0)

    def test_fence_for_a_different_successor_cannot_authorize_cutover(self):
        checkpoint = self.fence(next_stream='a' * 64)
        self.selected = dict(generation=2, activeStream=NEW, retired=[checkpoint])
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(self.candidate(), OTHER_NONCE)
        self.assertEqual(self.new_anchor.current['sequence'], 0)

    def test_unauthorized_or_stale_fencing_does_not_change_the_journal(self):
        self.assertTrue(self.admit(self.old_admission()))
        for changes in (dict(authorize=lambda _: False), dict(expected_head='a' * 64)):
            with self.assertRaisesRegex(CustodyDenied, FENCE_DENIED):
                self.fence(**changes)
        self.assertEqual(self.old_anchor.current['sequence'], 1)

    def test_uncertain_fence_never_returns_a_retirement_checkpoint(self):
        self.old_anchor.fail = True
        with self.assertRaisesRegex(CustodyDenied, FENCE_DENIED):
            self.fence()
        self.assertEqual(self.old_anchor.current['sequence'], 0)
        self.old_anchor.fail = False
        with self.assertRaises(CustodyDenied):
            self.admit(self.old_admission(), OTHER_NONCE)

    def test_authorization_lost_after_commit_returns_no_checkpoint(self):
        with self.assertRaisesRegex(CustodyDenied, FENCE_DENIED):
            self.fence(authorize=lambda _: self.old_anchor.current['sequence'] == 0)
        self.assertEqual(self.old_anchor.current['sequence'], 1)
        with self.assertRaises(CustodyDenied):
            self.admit(self.old_admission(), OTHER_NONCE)


if __name__ == '__main__':
    unittest.main()
