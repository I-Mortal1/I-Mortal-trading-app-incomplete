"""Offline regression tests for one-use anchored history admission."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_history_chunk_records import CALLER, SCOPE, STREAM, Checkpoint
from imortal_custody.common import CustodyDenied
from imortal_custody.history_request_admission import AnchoredHistoryRequestAdmission
from imortal_custody.journal import AuthorizationJournal


REPLAY_STREAM = '7' * 64
NONCE = 'ea985932-d46c-42d7-8828-28f8960ab4cf'
OTHER_NONCE = '4949a3ea-cfd6-4ea6-9aa4-c37d4e4c04a9'
DENIED = '^PROTECTED_HISTORY_REQUEST_ADMISSION_DENIED_OR_UNCERTAIN$'


class ReplayCheckpoint(Checkpoint):
    def read(self, stream):
        assert stream == REPLAY_STREAM
        return super().read(STREAM)

    def compare_and_swap(self, stream, previous, following):
        assert stream == REPLAY_STREAM
        return super().compare_and_swap(STREAM, previous, following)


class HistoryRequestAdmissionTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory(prefix='history-request-admission-')))
        self.path = directory / 'replay.sqlite'
        self.anchor = ReplayCheckpoint()
        self.seconds = 100
        self.verifications = []
        self.policy = lambda binding: dict(bindingDigest=binding, issuedAt=98, expiresAt=130)
        self.open_journal(bootstrap=True)

    def open_journal(self, *, bootstrap=False):
        self.journal = AuthorizationJournal(self.path, stream=REPLAY_STREAM, anchor=self.anchor, bootstrap=bootstrap)
        self.addCleanup(self.journal.close)

    def verify(self, binding):
        self.verifications.append(binding)
        return self.policy(binding)

    def clock(self):
        return self.seconds

    def admission(self, *, maximum=16):
        return AnchoredHistoryRequestAdmission(journal=self.journal, expected_stream=REPLAY_STREAM,
                                               verify=self.verify, clock=self.clock, max_events=maximum)

    def admit(self, admission=None, **changes):
        request = dict(owner=CALLER, scope=SCOPE, nonce=NONCE, operation='read-manifest', request_digest='a' * 64)
        return (admission or self.admission()).authorize_request(**(request | changes))

    def test_consumed_nonce_stays_spent_after_close_and_reopen(self):
        self.assertTrue(self.admit())
        self.journal.close()
        self.open_journal()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(operation='publish-manifest', request_digest='b' * 64)
        self.assertTrue(self.admit(nonce=OTHER_NONCE))
        self.assertEqual(self.anchor.current['sequence'], 2)

    def test_foreign_scope_invalid_method_and_bad_nonce_deny_before_verification(self):
        for changes in (dict(scope=dict(SCOPE, sessionId='foreign')), dict(operation='unexpected'),
                        dict(nonce=NONCE.upper()), dict(request_digest='0' * 64)):
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.admit(**changes)
        self.assertEqual(self.verifications, [])
        self.assertEqual(self.anchor.current['sequence'], 0)

    def test_wrong_binding_and_expired_or_overlong_leases_never_append(self):
        for lease in (lambda digest: dict(bindingDigest='b' * 64, issuedAt=98, expiresAt=130),
                      lambda digest: dict(bindingDigest=digest, issuedAt=98, expiresAt=100),
                      lambda digest: dict(bindingDigest=digest, issuedAt=98, expiresAt=159)):
            self.policy = lease
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.admit()
        self.assertEqual(self.anchor.current['sequence'], 0)

    def test_revocation_after_burn_withholds_admission_and_leaves_nonce_spent(self):
        self.policy = lambda binding: (
            dict(bindingDigest=binding, issuedAt=98, expiresAt=130)
            if self.anchor.current['sequence'] == 0 else None
        )
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit()
        self.assertEqual(self.anchor.current['sequence'], 1)
        self.policy = lambda binding: dict(bindingDigest=binding, issuedAt=98, expiresAt=130)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit()

    def test_uncertain_anchor_never_dispatches_or_retries(self):
        self.anchor.fail = True
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit()
        self.anchor.fail = False
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit()
        self.assertEqual(self.anchor.current['sequence'], 0)

    def test_full_stream_denies_until_independently_rotated(self):
        admission = self.admission(maximum=1)
        self.assertTrue(self.admit(admission))
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(admission, nonce=OTHER_NONCE)
        self.assertEqual(self.anchor.current['sequence'], 1)

    def test_clock_rollback_returns_no_admission(self):
        self.assertTrue(self.admit())
        self.seconds = 99
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.admit(nonce=OTHER_NONCE)
        self.assertEqual(self.anchor.current['sequence'], 1)


if __name__ == '__main__':
    unittest.main()
