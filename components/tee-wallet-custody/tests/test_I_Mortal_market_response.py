"""I_Mortal normalized catalog fixtures; no provider/network/signing access."""
import importlib.util
import json
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[3] / 'components/analysis-worker-containment/market_request.py'
spec = importlib.util.spec_from_file_location('I_Mortal_market_response', PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class MarketResponseTests(unittest.TestCase):
    def wire(self, value): return json.dumps(value, separators=(',', ':')).encode()
    def request(self, token=''):
        return self.wire(dict(protocol='imortal-public-market-request-v1', request_id='a'*32,
                              operation='market-page', catalog_id='catalog', page_token=token))
    def response(self, **changes):
        value = dict(protocol='imortal-public-market-response-v1', request_id='a'*32,
                     catalog_id='catalog', snapshot_id='snapshot', status='available',
                     markets=[dict(market_id='market', base_asset_id='base', quote_asset_id='quote')],
                     next_page_token='')
        value.update(changes); return self.wire(value)
    def reject(self, wire, request=None, **kwargs):
        with self.assertRaisesRegex(ValueError, '^PUBLIC_MARKET_RESPONSE_INVALID$'):
            module.parse_market_response(wire, self.request() if request is None else request, **kwargs)

    def test_first_page_and_bound_next_page(self):
        self.assertEqual(module.parse_market_response(self.response(next_page_token='next'), self.request())['next_page_token'], 'next')
        self.assertEqual(module.parse_market_response(self.response(), self.request('next'), expected_snapshot_id='snapshot')['snapshot_id'], 'snapshot')

    def test_wrong_request_or_catalog_denied(self):
        self.reject(self.response(request_id='b'*32)); self.reject(self.response(catalog_id='other'))

    def test_later_page_requires_broker_snapshot_binding(self):
        self.reject(self.response(), self.request('next'))
        self.reject(self.response(), self.request('next'), expected_snapshot_id='other')
        self.reject(self.response(), expected_snapshot_id='snapshot')
        self.reject(self.response(), self.request('next'), expected_snapshot_id=True)

    def test_no_current_page_loop_or_empty_continuation(self):
        self.reject(self.response(next_page_token='next'), self.request('next'), expected_snapshot_id='snapshot')
        self.reject(self.response(markets=[], next_page_token='next'))

    def test_stale_data_is_explicit_and_cannot_continue(self):
        self.assertEqual(module.parse_market_response(self.response(status='stale'), self.request())['status'], 'stale')
        self.reject(self.response(status='stale', next_page_token='next'))

    def test_unavailable_never_contains_invented_data(self):
        result = module.parse_market_response(self.response(status='unavailable', snapshot_id='', markets=[]), self.request())
        self.assertEqual(result['markets'], [])
        self.reject(self.response(status='unavailable'))
        self.reject(self.response(status='unavailable', snapshot_id='', markets=[], next_page_token='next'))

    def test_duplicate_markets_and_identical_assets_denied(self):
        row = dict(market_id='market', base_asset_id='base', quote_asset_id='quote')
        self.reject(self.response(markets=[row, row]))
        self.reject(self.response(markets=[dict(row, quote_asset_id='base')]))

    def test_no_provider_text_url_or_unknown_fields(self):
        self.reject(self.response(instructions='public-test-value'))
        for row in [dict(market_id='market', base_asset_id='base', quote_asset_id='quote', html='<b>test</b>'),
                    dict(market_id='https://example.invalid', base_asset_id='base', quote_asset_id='quote')]:
            self.reject(self.response(markets=[row]))
        self.reject(self.response(next_page_token='http://169.254.169.254'))

    def test_rows_and_bytes_bounded(self):
        rows = [dict(market_id='m'+str(n), base_asset_id='base', quote_asset_id='quote') for n in range(201)]
        self.reject(self.response(markets=rows))
        self.assertEqual(len(module.parse_market_response(self.response(markets=rows[:200]), self.request())['markets']), 200)
        self.reject(b' '*65537); self.reject(b'\xff'); self.reject(bytearray(self.response()))

    def test_malformed_duplicate_and_wrong_types(self):
        self.reject(self.response()[:-1]+b',"status":"available"}')
        self.reject(self.response()+b' '); self.reject(b'[]'); self.reject(b'NaN')
        for changes in [dict(markets={}), dict(markets=[None]), dict(snapshot_id=None), dict(status=True), dict(status='approved')]:
            self.reject(self.response(**changes))
        self.reject(self.response(), b'{}')


if __name__ == '__main__': unittest.main(verbosity=2)
