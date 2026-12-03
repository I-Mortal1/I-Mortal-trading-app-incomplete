"""Key-free regressions for protected CEX permission response handling."""
from importlib import import_module
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from imortal_custody.common import CustodyDenied


PROBE_RESPONSES = (
    ('binance', 'Binance', {'enableReading': True, 'enableSpotAndMarginTrading': True}),
    ('bybit', 'Bybit', {'retCode': 0, 'result': {}}),
    ('coinbase', 'Coinbase', {'can_view': True, 'can_trade': True, 'can_transfer': False}),
    ('kraken', 'Kraken', {'error': [], 'result': {}}),
    ('kucoin', 'Kucoin', {'code': '200000', 'data': {}}),
    ('lbank', 'Lbank', {'enableReading': True, 'enableSpotTrading': True,
                       'enableWithdrawals': False}),
)


class PermissionResponseBoundaryTests(unittest.TestCase):
    def test_probes_project_public_status_and_reject_active_responses(self):
        callbacks = []

        class ActiveValue:
            def __eq__(self, other):
                callbacks.append('comparison')
                return True

            def __deepcopy__(self, memo):
                callbacks.append('copy')
                return None

        request_digest = 'a' * 64
        bundle = {'request': {'subject_digest': request_digest}, 'payload': {},
                  'challenge': {}, 'root_receipt': {}, 'disclosure_receipt': {}}
        registry = SimpleNamespace(prepare_permission_egress=lambda *_: bundle)

        for venue, prefix, response in PROBE_RESPONSES:
            with self.subTest(venue=venue):
                module = import_module(f'imortal_custody.{venue}_permissions')
                handler_class = getattr(module, f'{prefix}PermissionHandler')
                handler = handler_class(registry=registry)
                request = {'venue_id': venue, 'action': 'exchange.probe',
                           'subject_digest': request_digest}
                # Transport request validation is covered by provider-specific tests.
                with patch.object(module, 'permission_request', return_value=True):
                    transport = SimpleNamespace(execute=lambda **_: response)
                    self.assertEqual(handler.execute(request, {}, egress=transport, authorize=lambda: True),
                                     {'authenticated': True, 'permissionVerificationRequired': True})
                    transport.execute = lambda **_: {**response, 'unexpected': ActiveValue()}
                    with self.assertRaises(CustodyDenied):
                        handler.execute(request, {}, egress=transport, authorize=lambda: True)
                self.assertEqual(callbacks, [])
