"""Overlapping local exchange requests with a disposable anchored SQLite stream."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock
import unittest

from imortal_custody.common import CustodyDenied, digest
from imortal_custody.exchange_outbound import ProtectedExchangeOutbound
from imortal_custody.journal import AuthorizationJournal, GENESIS


class FixtureAnchor:
    def __init__(self):
        self.checkpoint = {'sequence': 0, 'head': GENESIS}
        self.lock = Lock()

    def read(self, _stream):
        with self.lock:
            return dict(self.checkpoint)

    def compare_and_swap(self, _stream, previous, following):
        with self.lock:
            if self.checkpoint != previous:
                return False
            self.checkpoint = dict(following)
            return True


class FixtureEnrollment:
    def __init__(self, pairs, revoked, first_credential):
        self.pairs = pairs
        self.revoked = revoked
        self.first_credential = first_credential

    def is_current(self, credential, request, _now):
        return (credential, request) in self.pairs and not (
            credential == self.first_credential and self.revoked.is_set()
        )


class ExchangeOutboundMultiAccountTests(unittest.TestCase):
    def overlap(self, *, revoke_first):
        path = Path(self.enterContext(TemporaryDirectory(prefix='exchange-multi-account-'))) / 'outbound.sqlite'
        anchor, stream = FixtureAnchor(), '5' * 64
        first, second = '1' * 64, '2' * 64
        first_order = digest({'account_ref': 'a' * 64, 'credential_ref': first, 'order': 'one'})
        second_order = digest({'account_ref': 'b' * 64, 'credential_ref': second, 'order': 'one'})
        competing = digest({'account_ref': 'a' * 64, 'credential_ref': first, 'order': 'two'})
        entered, release, revoked = Event(), Event(), Event()
        enrollment = FixtureEnrollment(
            {(first, first_order), (second, second_order), (first, competing)}, revoked, first,
        )
        AuthorizationJournal(path, stream=stream, anchor=anchor, bootstrap=True).close()
        unexpected = []

        def guarded_order(credential, request, send=None):
            def prepare(*, authorize):
                authorize()
                if send is must_not_send:
                    unexpected.append('prepare')
                return {'id': request}

            def send_prepared(prepared, *, authorize):
                authorize()
                return prepared

            journal = AuthorizationJournal(path, stream=stream, anchor=anchor)
            try:
                outbound = ProtectedExchangeOutbound(journal=journal, enrollment=enrollment, clock_ms=lambda: 1000)
                return outbound.run(
                    credential_ref=credential, request_digest=request,
                    prepare=prepare, send=send or send_prepared,
                    authorize=lambda: True,
                )
            finally:
                journal.close()

        def hold_first(prepared, *, authorize):
            self.assertTrue(authorize())
            entered.set()
            self.assertTrue(release.wait(5))
            self.assertTrue(authorize())
            return prepared

        def must_not_send(*_args, **_kwargs):
            unexpected.append('send')
            self.fail('denied request reached send')

        with ThreadPoolExecutor(max_workers=2) as workers:
            pending = workers.submit(guarded_order, first, first_order, hold_first)
            try:
                self.assertTrue(entered.wait(5))
                for credential, request in ((first, competing), (second, first_order), (first, second_order)):
                    with self.assertRaises(CustodyDenied):
                        workers.submit(guarded_order, credential, request, must_not_send).result(timeout=5)
                if revoke_first:
                    revoked.set()
                self.assertEqual(workers.submit(guarded_order, second, second_order).result(timeout=5),
                                 {'id': second_order})
                self.assertFalse(pending.done())
            finally:
                release.set()
            if revoke_first:
                with self.assertRaises(CustodyDenied):
                    pending.result(timeout=5)
            else:
                self.assertEqual(pending.result(timeout=5), {'id': first_order})

        for credential, request in ((first, first_order), (second, second_order)):
            with self.assertRaises(CustodyDenied):
                guarded_order(credential, request, must_not_send)
        if revoke_first:
            revoked.clear()
            with self.assertRaises(CustodyDenied):
                guarded_order(first, competing, must_not_send)
        else:
            self.assertEqual(guarded_order(first, competing), {'id': competing})
        self.assertEqual(unexpected, [])

    def test_distinct_accounts_complete_while_same_credential_and_cross_account_pairs_deny(self):
        self.overlap(revoke_first=False)

    def test_revocation_withholds_only_the_affected_account_result(self):
        self.overlap(revoke_first=True)
