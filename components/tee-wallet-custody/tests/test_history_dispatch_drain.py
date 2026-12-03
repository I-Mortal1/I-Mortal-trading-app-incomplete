"""Offline drain checks against the real protected history dispatcher."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import sys
from threading import Event
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_history_admission_cutover import NEW, OLD, SelectionCheckpoint
import test_history_manifest_records as history_fixture
from test_history_chunk_records import CALLER, SCOPE
from test_history_request_admission import NONCE
from imortal_custody.common import CustodyDenied
from imortal_custody.history_admission_cutover import AnchoredHistoryAdmissionCutover
from imortal_custody.history_delivery_ledger import HistoryDeliveryLedger
from imortal_custody.history_dispatch_drain import HistoryDispatchDrain
from imortal_custody.history_manifest_records import _wire
from imortal_custody.history_native_gateway import HistoryNativeGateway
from imortal_custody.journal import AuthorizationJournal


DENIED = '^PROTECTED_HISTORY_DISPATCH_DRAIN_DENIED_OR_UNCERTAIN$'
DELIVERY_STREAM = 'b' * 64
FRAME = _wire(dict(protocol='imortal-history-native-request-v1', operation='read-manifest',
                  nonce=NONCE, owner=CALLER, scope=SCOPE, payload=None)).decode()


class HistoryDispatchDrainTests(unittest.TestCase):
    def setUp(self):
        fixture = history_fixture.HistoryManifestRecordsTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.anchor = SelectionCheckpoint(OLD)
        self.journal = AuthorizationJournal(fixture.directory / 'replay.sqlite', stream=OLD,
                                            anchor=self.anchor, bootstrap=True)
        self.addCleanup(self.journal.close)
        self.delivery_anchor = SelectionCheckpoint(DELIVERY_STREAM)
        self.open_deliveries(bootstrap=True)

        def selection():
            return dict(generation=1, activeStream=OLD, retired=[])

        def verify(binding):
            return dict(bindingDigest=binding, issuedAt=98, expiresAt=130)

        admission = AnchoredHistoryAdmissionCutover(
            selection=selection(), read_selection=selection, active=self.journal, retired=(),
            verify=verify, clock=lambda: 100, max_events=16,
        )
        self.gateway = HistoryNativeGateway(chunks=fixture.chunks, manifests=fixture.port,
                                            authorize_request=admission.authorize_request)
        self.drain = self.make_drain()

    def open_deliveries(self, *, bootstrap=False):
        self.delivery_journal = AuthorizationJournal(
            self.fixture.directory / 'deliveries.sqlite', stream=DELIVERY_STREAM,
            anchor=self.delivery_anchor, bootstrap=bootstrap,
        )
        self.addCleanup(self.delivery_journal.close)
        self.deliveries = HistoryDeliveryLedger(journal=self.delivery_journal, stream=DELIVERY_STREAM,
                                                replay_stream=OLD, max_replies=16)

    def make_drain(self):
        return HistoryDispatchDrain(gateway=self.gateway, journal=self.journal, deliveries=self.deliveries)

    def retire(self):
        state = self.anchor.current
        return self.drain.retire(expected_sequence=state['sequence'], expected_head=state['head'],
                                 authorize=lambda _: True)

    def exchange(self, current=lambda: True):
        replies = []
        def deliver(reply, expected):
            replies.append(reply)
            return expected

        self.dispatch(deliver, current)
        return replies[0]

    def dispatch(self, deliver, current=lambda: True):
        return self.drain.dispatch(FRAME, authenticated_owner=CALLER, channel_current=current, deliver=deliver)

    def test_busy_dispatch_withholds_retirement_until_the_owned_operation_finishes(self):
        entered, release = Event(), Event()

        def held_channel():
            entered.set()
            if not release.wait(5):
                raise TimeoutError()
            return False

        with ThreadPoolExecutor(max_workers=1) as pool:
            active = pool.submit(self.exchange, held_channel)
            try:
                self.assertTrue(entered.wait(5))
                self.drain.begin_drain(NEW, authorize=lambda _: True)
                with self.assertRaisesRegex(CustodyDenied, DENIED):
                    self.exchange()
                with self.assertRaisesRegex(CustodyDenied, DENIED):
                    self.retire()
                self.assertEqual(self.anchor.current['sequence'], 0)
            finally:
                release.set()
            with self.assertRaises(CustodyDenied):
                active.result(timeout=5)
        self.assertEqual(self.retire()['sequence'], 1)

    def test_unauthorized_drain_does_not_suspend_existing_dispatch(self):
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.drain.begin_drain(NEW, authorize=lambda _: False)
        self.assertIn('"result":null', self.exchange())

    def test_retirement_requires_drain_and_drain_target_cannot_change(self):
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire()
        self.drain.begin_drain(NEW, authorize=lambda _: True)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.drain.begin_drain('a' * 64, authorize=lambda _: True)
        self.assertEqual(self.retire()['sequence'], 1)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire()

    def test_wrong_journal_is_denied_before_the_gateway_is_exposed(self):
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            HistoryDispatchDrain(gateway=self.gateway, journal=self.fixture.manifest_journal,
                                 deliveries=self.deliveries)

    def test_retirement_uncertainty_never_reopens_admission_or_retries(self):
        self.drain.begin_drain(NEW, authorize=lambda _: True)
        self.anchor.fail = True
        with self.assertRaises(CustodyDenied):
            self.retire()
        self.anchor.fail = False
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.exchange()

    def test_denied_gateway_exchange_releases_the_local_dispatch_lease(self):
        with self.assertRaises(CustodyDenied):
            self.exchange(lambda: False)
        self.drain.begin_drain(NEW, authorize=lambda _: True)
        self.assertEqual(self.retire()['sequence'], 1)

    def test_retirement_waits_for_exact_reply_acknowledgement(self):
        entered, release = Event(), Event()

        def try_retire():
            try:
                self.assertTrue(entered.wait(5))
                self.drain.begin_drain(NEW, authorize=lambda _: True)
                with self.assertRaisesRegex(CustodyDenied, DENIED):
                    self.retire()
                self.assertEqual(self.anchor.current['sequence'], 1)
            finally:
                release.set()

        def deliver(reply, expected):
            entered.set()
            self.assertTrue(release.wait(5))
            self.assertEqual(sha256(reply.encode()).hexdigest(), expected)
            return expected

        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(try_retire)
            self.dispatch(deliver)
            worker.result(timeout=5)
        self.assertEqual(self.retire()['sequence'], 2)

    def test_wrong_acknowledgement_leaves_delivery_uncertain(self):
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.dispatch(lambda reply, expected: 'a' * 64)
        self.drain.begin_drain(NEW, authorize=lambda _: True)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire()
        self.assertEqual(self.anchor.current['sequence'], 1)

    def test_channel_loss_after_acknowledgement_remains_uncertain(self):
        current = True
        def deliver(reply, expected):
            nonlocal current
            current = False
            return expected

        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.dispatch(deliver, lambda: current)
        self.drain.begin_drain(NEW, authorize=lambda _: True)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.retire()

    def test_delivery_exception_disables_later_dispatch_without_retry(self):
        calls = []
        def deliver(reply, expected):
            calls.append(expected)
            raise OSError()

        for _ in range(2):
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.dispatch(deliver)
        self.assertEqual(len(calls), 1)

    def test_pending_delivery_blocks_startup_after_journal_reopen(self):
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.dispatch(lambda reply, expected: 'a' * 64)
        self.delivery_journal.close()
        self.open_deliveries()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.make_drain()
        self.assertEqual(self.delivery_anchor.current['sequence'], 1)

    def test_acknowledged_delivery_stays_clear_after_reopen(self):
        self.assertIn('"result":null', self.exchange())
        self.delivery_journal.close()
        self.open_deliveries()
        self.drain = self.make_drain()
        self.drain.begin_drain(NEW, authorize=lambda _: True)
        self.assertEqual(self.retire()['sequence'], 2)
        self.assertEqual(self.delivery_anchor.current['sequence'], 2)

    def test_ledger_failure_prevents_transport_delivery(self):
        self.delivery_anchor.fail = True
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.dispatch(lambda *_: self.fail('unexpected delivery'))

    def test_acknowledgement_append_uncertainty_remains_blocked_after_reopen(self):
        def deliver(reply, expected):
            self.delivery_anchor.fail = True
            return expected

        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.dispatch(deliver)
        self.delivery_journal.close()
        self.delivery_anchor.fail = False
        with self.assertRaises(CustodyDenied):
            self.open_deliveries()

    def test_duplicate_acknowledgement_and_wrong_digest_do_not_clear_pending(self):
        pending, other = 'a' * 64, 'c' * 64
        self.deliveries.prepare(pending)
        with self.assertRaises(CustodyDenied):
            self.deliveries.acknowledge(other)
        with self.assertRaises(CustodyDenied):
            self.deliveries.require_clear()
        self.deliveries.acknowledge(pending)
        with self.assertRaises(CustodyDenied):
            self.deliveries.acknowledge(pending)
        self.deliveries.require_clear()

    def evidence(self, reply, resolution='acknowledged'):
        return dict(replyDigest=reply, proofDigest='d' * 64, resolution=resolution,
                    **self.delivery_anchor.current)

    def test_exact_independently_admitted_recovery_survives_reopen(self):
        reply = 'a' * 64
        self.deliveries.prepare(reply)
        evidence = self.evidence(reply)
        self.deliveries.resolve_pending(evidence, authorize=lambda _: True)
        with self.assertRaises(CustodyDenied):
            self.deliveries.resolve_pending(evidence, authorize=lambda _: True)
        self.delivery_journal.close()
        self.open_deliveries()
        self.assertTrue(self.deliveries.require_clear())

    def test_fenced_transport_recovery_only_allows_retirement_after_reopen(self):
        reply = 'a' * 64
        self.deliveries.prepare(reply)
        self.deliveries.resolve_pending(self.evidence(reply, 'transport-fenced'), authorize=lambda _: True)
        self.delivery_journal.close()
        self.open_deliveries()
        self.drain = self.make_drain()
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.exchange()
        with self.assertRaises(CustodyDenied):
            self.deliveries.prepare('c' * 64)
        self.drain.begin_drain(NEW, authorize=lambda _: True)
        self.assertEqual(self.retire()['sequence'], 1)

    def test_wrong_reply_or_checkpoint_and_unverified_evidence_stay_pending(self):
        reply = 'a' * 64
        self.deliveries.prepare(reply)
        valid = self.evidence(reply)
        for evidence, authorization in (
            (dict(valid, replyDigest='b' * 64), lambda _: self.fail('unexpected authorization')),
            (dict(valid, head='b' * 64), lambda _: self.fail('unexpected authorization')),
            (valid, lambda _: 1),
        ):
            with self.assertRaises(CustodyDenied):
                self.deliveries.resolve_pending(evidence, authorize=authorization)
        with self.assertRaises(CustodyDenied):
            self.deliveries.require_clear()
        self.assertEqual(self.delivery_anchor.current['sequence'], 1)

    def test_recovering_one_reply_keeps_other_unresolved_reply_pending(self):
        first, second = 'a' * 64, 'b' * 64
        self.deliveries.prepare(first)
        self.deliveries.prepare(second)
        self.deliveries.resolve_pending(self.evidence(first), authorize=lambda _: True)
        with self.assertRaises(CustodyDenied):
            self.deliveries.require_clear()
        self.deliveries.resolve_pending(self.evidence(second, 'transport-fenced'), authorize=lambda _: True)
        self.assertFalse(self.deliveries.require_clear())

    def test_uncertain_recovery_anchor_does_not_authorize_startup(self):
        reply = 'a' * 64
        self.deliveries.prepare(reply)
        self.delivery_anchor.fail = True
        with self.assertRaises(CustodyDenied):
            self.deliveries.resolve_pending(self.evidence(reply), authorize=lambda _: True)
        self.delivery_journal.close()
        self.delivery_anchor.fail = False
        with self.assertRaises(CustodyDenied):
            self.open_deliveries()


if __name__ == '__main__':
    unittest.main()
