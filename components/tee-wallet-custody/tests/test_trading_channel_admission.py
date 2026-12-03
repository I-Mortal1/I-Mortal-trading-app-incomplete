"""Early gateway denial checks without credentials, signing, storage, or network."""
import unittest
from types import SimpleNamespace

from imortal_custody.common import CustodyDenied, digest
from imortal_custody.trading_catalog import VENUES
from imortal_custody.dex_execution_admission import DEX_VENUES
from imortal_custody.trading_operations import ProtectedTradingOperations, public_result


class UnregisteredVenue:
    handlers = {}

    @staticmethod
    def _request(request):
        return request


class TradingChannelAdmissionTests(unittest.TestCase):
    def test_order_status_projects_plain_data_and_rejects_active_fields(self):
        calls = []

        class ActiveSymbol(str):
            def replace(self, *args):
                calls.append('replace')
                return 'BTC-USD'

        status = dict(id='42', symbol='BTC/USD', status='open', filled=0.25, remaining=0.75)
        result = public_result('exchange.status', 'kraken', status)
        self.assertEqual(result, status)
        self.assertIsNot(result, status)
        with self.assertRaisesRegex(CustodyDenied, '^TRADING_PUBLIC_RESULT_REJECTED$'):
            public_result('exchange.status', 'kraken', dict(status, symbol=ActiveSymbol('BTC/USD')))
        self.assertEqual(calls, [])

    def test_active_attestation_result_rejects_before_consuming_authorization(self):
        workflow = object.__new__(ProtectedTradingOperations)
        workflow.handlers = {'kraken': None}
        workflow.platform = 'amd-sev-snp'
        workflow.channel = 'a' * 64
        workflow.clock = lambda: 1000
        workflow.last = -1
        calls = []

        class Active(dict):
            def get(self, key, default=None):
                calls.append(key)
                return super().get(key, default)

        subject = dict(account_ref='1' * 64, device_ref='2' * 64,
                       session_ref='3' * 64, grant_ref='4' * 64)
        request = workflow.describe(venue_id='kraken', action='exchange.order',
                                    subject_digest=digest(subject), intent_ref='5' * 64,
                                    intent_digest='6' * 64, command_digest='7' * 64)
        challenge = {'request_id': '8' * 64, 'nonce': '9' * 64, 'issued_at': 999, 'scope': {
            'subject': subject, 'operation': 'exchange.order',
            'resource_digest': digest(request), 'workload_digest': 'b' * 64,
        }}
        workflow.authority = SimpleNamespace(
            policy='c' * 64,
            journal=SimpleNamespace(current=lambda _: {'execution_slot': workflow.slot(request)}),
            consume=lambda *args, **kwargs: calls.append('consume'),
        )
        workflow.attestation = SimpleNamespace(verify=lambda *args, **kwargs: Active())
        with self.assertRaisesRegex(CustodyDenied, '^TRADING_ATTESTATION_REQUIRED$'):
            workflow.execute(request=request, challenge=challenge, root_receipt={},
                             vendor_token='public-fixture', channel_authorize=lambda: True)
        self.assertEqual(calls, [])
        workflow.attestation = SimpleNamespace(verify=lambda token, binding, **kwargs: {
            'platform': workflow.platform, 'binding_digest': digest(binding), 'expires_at': 1050,
        })
        for registry in (SimpleNamespace(), SimpleNamespace(cex_binding_is_current=lambda *_: False)):
            workflow.registry = registry
            with self.assertRaisesRegex(CustodyDenied, '^PROTECTED_CEX_BINDING_REQUIRED$'):
                workflow.execute(request=request, challenge=challenge, root_receipt={},
                                 vendor_token='public-fixture', channel_authorize=lambda: True)
        self.assertEqual(calls, [])
        workflow.registry = SimpleNamespace(cex_binding_is_current=lambda *_: True)
        with self.assertRaisesRegex(CustodyDenied, '^TRADING_GRANT_RETIRED_OR_UNVERIFIED$'):
            workflow.execute(request=request, challenge=challenge, root_receipt={},
                             vendor_token='public-fixture', channel_authorize=lambda: True)
        self.assertEqual(calls, [])

    def test_read_challenge_cannot_authorize_an_order_for_any_cex(self):
        workflow = object.__new__(ProtectedTradingOperations)
        workflow.handlers = dict.fromkeys(VENUES - DEX_VENUES)
        reads = []
        workflow.authority = SimpleNamespace(journal=SimpleNamespace(current=reads.append))
        subject = dict(account_ref='1' * 64, device_ref='2' * 64,
                       session_ref='3' * 64, grant_ref='4' * 64)
        challenge = {'request_id': 'a' * 64,
                     'scope': {'subject': subject, 'operation': 'exchange.read'}}
        for venue in sorted(workflow.handlers):
            request = workflow.describe(venue_id=venue, action='exchange.order',
                                        subject_digest=digest(subject), intent_ref='5' * 64,
                                        intent_digest='6' * 64, command_digest='7' * 64)
            with self.subTest(venue=venue), self.assertRaisesRegex(
                CustodyDenied, '^TRADING_ROOT_AUTHORIZATION_REQUIRED$',
            ):
                workflow.execute(request=request, challenge=challenge, root_receipt={},
                                 channel_authorize=lambda: True)
        self.assertEqual(reads, [])

    def test_order_challenge_cannot_authorize_a_different_order_for_any_cex(self):
        workflow = object.__new__(ProtectedTradingOperations)
        workflow.handlers = dict.fromkeys(VENUES - DEX_VENUES)
        reads = []
        workflow.authority = SimpleNamespace(journal=SimpleNamespace(current=reads.append))
        subject = dict(account_ref='1' * 64, device_ref='2' * 64,
                       session_ref='3' * 64, grant_ref='4' * 64)
        for venue in sorted(workflow.handlers):
            request = workflow.describe(venue_id=venue, action='exchange.order',
                                        subject_digest=digest(subject), intent_ref='5' * 64,
                                        intent_digest='6' * 64, command_digest='7' * 64)
            challenge = {'request_id': 'a' * 64, 'scope': {
                'subject': subject, 'operation': 'exchange.order',
                'resource_digest': digest(dict(request, command_digest='8' * 64)),
            }}
            with self.subTest(venue=venue), self.assertRaisesRegex(
                CustodyDenied, '^TRADING_ROOT_AUTHORIZATION_REQUIRED$',
            ):
                workflow.execute(request=request, challenge=challenge, root_receipt={},
                                 channel_authorize=lambda: True)
        self.assertEqual(reads, [])

    def test_active_root_receipt_rejects_before_journal_access(self):
        workflow = object.__new__(ProtectedTradingOperations)
        workflow.handlers = {'kraken': None}
        request = workflow.describe(venue_id='kraken', action='exchange.order',
                                    subject_digest='1' * 64, intent_ref='2' * 64,
                                    intent_digest='3' * 64, command_digest='4' * 64)
        calls = []

        class Active:
            def __deepcopy__(self, memo):
                calls.append('copy')

        with self.assertRaisesRegex(CustodyDenied, '^TRADING_ROOT_AUTHORIZATION_REQUIRED$'):
            workflow.execute(request=request, challenge={}, root_receipt=Active(),
                             channel_authorize=lambda: True)
        self.assertEqual(calls, [])

    def test_challenge_rejects_cross_user_subject_substitution_for_every_cex(self):
        workflow = object.__new__(ProtectedTradingOperations)
        # Register fixture entries to exercise the subject check, including venues
        # whose production handlers are deliberately unavailable.
        venues = VENUES - DEX_VENUES
        workflow.handlers = dict.fromkeys(venues)
        subject = dict(account_ref='1' * 64, device_ref='2' * 64,
                       session_ref='3' * 64, grant_ref='4' * 64)
        for venue in sorted(venues):
            request = workflow.describe(venue_id=venue, action='exchange.order',
                                        subject_digest=digest(subject), intent_ref='5' * 64,
                                        intent_digest='6' * 64, command_digest='7' * 64)
            for field in subject:
                with self.subTest(venue=venue, field=field), self.assertRaisesRegex(
                    CustodyDenied, '^TRADING_SUBJECT_REQUIRED$',
                ):
                    workflow.challenge(request=request, subject={**subject, field: '8' * 64},
                                       workload_digest='9' * 64, policy_revision=1, grant_revision=1)

    def test_active_request_rejects_without_using_object_hooks(self):
        calls = []

        class Active(dict):
            def __getitem__(self, key):
                calls.append(key)
                return super().__getitem__(key)

        workflow = object.__new__(ProtectedTradingOperations)
        for request in (Active(venue_id='kraken'), {'venue_id': Active()}):
            with self.assertRaisesRegex(CustodyDenied, '^TRADING_REQUEST_REJECTED$'):
                workflow.execute(request=request, challenge=None, root_receipt=None,
                                 channel_authorize=lambda: True)
        self.assertEqual(calls, [])

    def test_missing_or_denied_channel_rejects_before_request_access(self):
        for authorize in (None, False, lambda: False, lambda: 1):
            with self.subTest(authorize=authorize), self.assertRaisesRegex(
                CustodyDenied, '^TRADING_CHANNEL_REQUIRED$',
            ):
                ProtectedTradingOperations.execute(
                    None, request=None, challenge=None, root_receipt=None,
                    channel_authorize=authorize,
                )

    def test_unregistered_venue_rejects_before_authority_access(self):
        workflow = UnregisteredVenue()
        request = {'venue_id': 'okx'}
        with self.assertRaisesRegex(CustodyDenied, '^TRADING_OPERATION_UNSUPPORTED$'):
            ProtectedTradingOperations.challenge(
                workflow, request=request, subject=None, workload_digest=None,
                policy_revision=None, grant_revision=None,
            )
        with self.assertRaisesRegex(CustodyDenied, '^TRADING_OPERATION_UNSUPPORTED$'):
            ProtectedTradingOperations.execute(
                workflow, request=request, challenge=None, root_receipt=None,
                channel_authorize=lambda: True,
            )
