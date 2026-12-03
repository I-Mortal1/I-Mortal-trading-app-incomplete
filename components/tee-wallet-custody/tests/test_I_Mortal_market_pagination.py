"""I_Mortal broker traversal fixtures; public identifiers and synthetic clock."""
import importlib.util
import json
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[3] / 'components/analysis-worker-containment/market_request.py'
spec = importlib.util.spec_from_file_location('I_Mortal_market_pagination', PATH)
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


class PaginationTests(unittest.TestCase):
    def state(self):
        return module.MarketPagination(account_id='account', catalog_id='catalog', started_ms=0, expires_ms=60000)
    def wires(self, n=0, current='', next_token='', snapshot='snapshot', catalog='catalog', status='available'):
        request = dict(protocol='imortal-public-market-request-v1', request_id=format(n, '032x'),
                       operation='market-page', catalog_id=catalog, page_token=current)
        response = dict(protocol='imortal-public-market-response-v1', request_id=request['request_id'],
                        catalog_id=catalog, snapshot_id=snapshot, status=status,
                        markets=[dict(market_id='m'+str(n), base_asset_id='base', quote_asset_id='quote')],
                        next_page_token=next_token)
        return tuple(json.dumps(v, separators=(',', ':')).encode() for v in (response, request))
    def accept(self, state, wires, **kwargs):
        return state.accept(*wires, **dict(account_id='account', now_ms=1, **kwargs))
    def reject(self, state, wires, **kwargs):
        with self.assertRaisesRegex(ValueError, '^PUBLIC_MARKET_PAGINATION_INVALID$'):
            state.accept(*wires, **({'account_id':'account', 'now_ms':1} | kwargs))

    def test_multi_page_traversal_then_closed(self):
        state = self.state()
        self.accept(state, self.wires(next_token='p1'))
        self.accept(state, self.wires(1, 'p1', 'p2'))
        self.accept(state, self.wires(2, 'p2'))
        self.reject(state, self.wires(3))

    def test_account_and_catalog_mismatch_do_not_consume_page(self):
        state = self.state(); wires = self.wires()
        self.reject(state, wires, account_id='other')
        self.reject(state, self.wires(catalog='other'))
        self.accept(state, wires)

    def test_page_cannot_skip_or_restart(self):
        state = self.state(); self.accept(state, self.wires(next_token='p1'))
        self.reject(state, self.wires(1, 'p2'))
        self.reject(state, self.wires(1))
        self.accept(state, self.wires(1, 'p1'))

    def test_snapshot_drift_does_not_consume_page(self):
        state = self.state(); self.accept(state, self.wires(next_token='p1'))
        self.reject(state, self.wires(1, 'p1', snapshot='other'))
        self.accept(state, self.wires(1, 'p1'))

    def test_nonadjacent_cycle_denied(self):
        state = self.state(); self.accept(state, self.wires(next_token='p1'))
        self.accept(state, self.wires(1, 'p1', 'p2'))
        self.reject(state, self.wires(2, 'p2', 'p1'))
        self.accept(state, self.wires(2, 'p2'))

    def test_request_replay_and_cross_page_duplicate_denied(self):
        state = self.state(); self.accept(state, self.wires(next_token='p1'))
        self.reject(state, self.wires(0, 'p1'))
        response, request = self.wires(1, 'p1')
        value = json.loads(response); value['markets'][0]['market_id'] = 'm0'
        self.reject(state, (json.dumps(value, separators=(',', ':')).encode(), request))
        self.accept(state, (response, request))

    def test_deadline_and_rollback_retire_state(self):
        for now in [60000, -1, True]:
            state = self.state(); self.reject(state, self.wires(), now_ms=now)
            self.reject(state, self.wires(), now_ms=1)
        state = self.state(); self.accept(state, self.wires(next_token='p1'))
        self.reject(state, self.wires(1, 'p1'), now_ms=0)

    def test_page_limit_allows_last_page_but_no_continuation(self):
        state = self.state()
        for n in range(99): self.accept(state, self.wires(n, '' if n == 0 else 'p'+str(n), 'p'+str(n+1)))
        self.reject(state, self.wires(99, 'p99', 'p100'))
        self.accept(state, self.wires(99, 'p99'))

    def test_explicit_close_and_restart_drop_old_references(self):
        state = self.state(); self.accept(state, self.wires(next_token='p1')); state.close()
        self.reject(state, self.wires(1, 'p1'))
        self.reject(self.state(), self.wires(1, 'p1'))

    def test_repr_and_invalid_constructor(self):
        self.assertNotIn('account', repr(self.state()))
        for changes in [dict(started_ms=True), dict(expires_ms=60001), dict(account_id='../test')]:
            with self.assertRaisesRegex(ValueError, 'PUBLIC_MARKET_PAGINATION_INVALID'):
                module.MarketPagination(**(dict(account_id='account', catalog_id='catalog', started_ms=0, expires_ms=60000) | changes))


if __name__ == '__main__': unittest.main(verbosity=2)
