"""I_Mortal public wire fixtures only; no network, credentials or model loading."""
import importlib.util
import json
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[3] / 'components/analysis-worker-containment/market_request.py'
spec = importlib.util.spec_from_file_location('I_Mortal_market_request', PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class MarketRequestTests(unittest.TestCase):
    def request(self, **changes):
        value = dict(protocol='imortal-public-market-request-v1', request_id='a'*32,
                     operation='market-page', catalog_id='approved_catalog', page_token='')
        value.update(changes)
        return json.dumps(value, separators=(',', ':')).encode('utf-8')

    def reject(self, wire):
        with self.assertRaisesRegex(ValueError, '^PUBLIC_MARKET_REQUEST_INVALID$'):
            module.parse_market_request(wire)

    def test_first_and_later_page_references(self):
        for token in ['', 'public_page-reference_2']:
            self.assertEqual(module.parse_market_request(self.request(page_token=token))['page_token'], token)

    def test_no_authorization_or_catalog_existence_inferred(self):
        self.assertEqual(module.parse_market_request(self.request(catalog_id='unknown'))['catalog_id'], 'unknown')

    def test_mutating_return_does_not_change_later_requests(self):
        result = module.parse_market_request(self.request()); result['operation'] = 'changed'
        self.assertEqual(module.parse_market_request(self.request())['operation'], 'market-page')

    def test_no_generic_network_file_or_credential_fields(self):
        for field in ['url', 'headers', 'path', 'command', 'credential', 'token_exchange', '__proto__']:
            with self.subTest(field=field): self.reject(self.request(**{field: 'public-test-value'}))

    def test_no_signing_admin_or_exchange_operation(self):
        for operation in ['sign', 'shell', 'fetch', 'token-exchange', 'read-file', 'market-page\n']:
            with self.subTest(operation=operation): self.reject(self.request(operation=operation))

    def test_destination_in_reference_denied(self):
        for reference in ['http://169.254.169.254', 'metadata.google.internal', '../env', '/etc/test', 'a\n', 'a'*65]:
            self.reject(self.request(catalog_id=reference))

    def test_bounded_page_reference_not_arbitrary_provider_cursor(self):
        for token in ['https://example.invalid', '../test', 'x'*129, 'x\n', '\u00e9']:
            self.reject(self.request(page_token=token))

    def test_exact_field_types_and_request_binding(self):
        for field in ['protocol', 'request_id', 'operation', 'catalog_id', 'page_token']:
            for value in [None, True, 1, [], {}]: self.reject(self.request(**{field: value}))
        self.reject(self.request(request_id='A'*32))

    def test_duplicate_missing_and_noncanonical_json(self):
        wire = self.request()
        self.reject(wire[:-1] + b',"operation":"market-page"}')
        self.reject(b'{}'); self.reject(b'[]'); self.reject(wire+b' ')
        self.reject(wire.replace(b'"market-page"', b'"market\\u002dpage"'))

    def test_byte_boundary_invalid_encoding_and_deep_input(self):
        for wire in [self.request().decode(), bytearray(self.request()), b'', b' '*2049,
                     b'\xff', b'['*1000+b']'*1000, b'NaN']:
            self.reject(wire)


if __name__ == '__main__': unittest.main(verbosity=2)
