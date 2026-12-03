"""I_Mortal single-owner dispatch lifecycle fixtures, no actual dispatch."""
import importlib.util
import json
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[3] / 'components/analysis-worker-containment/market_request.py'
spec = importlib.util.spec_from_file_location('I_Mortal_market_reservation', PATH)
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


class MarketReservationTests(unittest.TestCase):
    def state(self):
        return module.MarketPageReservation(account_id='account', catalog_id='catalog', started_ms=0, expires_ms=60000)
    def wire(self, value): return json.dumps(value, separators=(',', ':')).encode()
    def request(self, n=0, token=''):
        return self.wire(dict(protocol='imortal-public-market-request-v1', request_id=format(n, '032x'),
                              operation='market-page', catalog_id='catalog', page_token=token))
    def response(self, n=0, token='', **changes):
        value = dict(protocol='imortal-public-market-response-v1', request_id=format(n, '032x'),
                     catalog_id='catalog', snapshot_id='snapshot', status='available',
                     markets=[dict(market_id='m'+str(n), base_asset_id='base', quote_asset_id='quote')], next_page_token=token)
        value.update(changes); return self.wire(value)
    def begin(self, state, wire=None, **changes):
        return state.begin(self.request() if wire is None else wire, **(dict(account_id='account', now_ms=1) | changes))
    def finish(self, state, wire=None, **changes):
        return state.finish(self.response() if wire is None else wire, **(dict(account_id='account', now_ms=2) | changes))
    def denied(self, action):
        with self.assertRaisesRegex(ValueError, '^PUBLIC_MARKET_RESERVATION_INVALID$'): action()

    def test_positive_two_page_lifecycle(self):
        state = self.state()
        self.assertEqual(self.begin(state), dict(catalog_id='catalog', page_token='', snapshot_id=None))
        self.finish(state, self.response(token='next'))
        self.assertEqual(self.begin(state, self.request(1, 'next'), now_ms=3)['snapshot_id'], 'snapshot')
        self.finish(state, self.response(1), now_ms=4)
        self.denied(lambda: self.begin(state))

    def test_completion_without_preflight_denied(self):
        state = self.state(); self.denied(lambda: self.finish(state))
        self.begin(state); self.finish(state)

    def test_concurrent_or_duplicate_begin_does_not_replace_pending(self):
        state = self.state(); self.begin(state)
        self.denied(lambda: self.begin(state, self.request(1)))
        self.denied(lambda: self.begin(state))
        self.finish(state)

    def test_malformed_or_wrong_account_preflight_never_reserves(self):
        state = self.state()
        self.denied(lambda: self.begin(state, b'{}'))
        self.denied(lambda: self.begin(state, account_id='other'))
        self.begin(state); self.finish(state)

    def test_wrong_response_binding_retires_pending_and_traversal(self):
        state = self.state(); self.begin(state)
        self.denied(lambda: self.finish(state, self.response(1)))
        self.denied(lambda: self.finish(state))
        self.denied(lambda: self.begin(state))

    def test_revoked_or_wrong_account_finish_never_publishes(self):
        state = self.state(); self.begin(state)
        self.denied(lambda: self.finish(state, account_id='other'))
        self.denied(lambda: self.finish(state))

    def test_expiry_and_rollback_finish_retire_pending(self):
        for now in [0, 60000, True]:
            state = self.state(); self.begin(state)
            self.denied(lambda: self.finish(state, now_ms=now))
            self.denied(lambda: self.finish(state))

    def test_cancel_blocks_late_completion_and_requires_fresh_traversal(self):
        state = self.state(); self.begin(state); state.close(); state.close()
        self.denied(lambda: self.finish(state)); self.denied(lambda: self.begin(state))
        fresh = self.state(); self.begin(fresh); self.finish(fresh)

    def test_returned_reference_mutation_does_not_replace_pending(self):
        state = self.state(); result = self.begin(state)
        result['catalog_id'] = 'other'; result['snapshot_id'] = 'other'
        self.assertEqual(self.finish(state)['catalog_id'], 'catalog')

    def test_unavailable_closes_and_repr_omits_context(self):
        state = self.state(); self.begin(state)
        result = self.finish(state, self.response(status='unavailable', snapshot_id='', markets=[]))
        self.assertEqual(result['status'], 'unavailable')
        self.denied(lambda: self.begin(state))
        self.assertNotIn('account', repr(state)); self.assertNotIn('catalog', repr(state))


if __name__ == '__main__': unittest.main(verbosity=2)
