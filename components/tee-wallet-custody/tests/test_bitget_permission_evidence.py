"""Key-free composition regression for the unselected Bitget candidate."""
from hashlib import sha256
import json
import ssl
from types import SimpleNamespace
import unittest

from imortal_custody import bitget_permission_evidence as bitget
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.private_records import RecordScope


class BitgetPermissionEvidenceTests(unittest.TestCase):
    def test_listing_requires_the_exact_nonempty_ip_allowlist(self):
        ips = ('192.0.2.10', '2001:db8::1')
        row = {'subAccountUid': '123', 'subAccountApiKey': 'public_fixture', 'permList': ['spot_trade']}

        def verify(extra, expected=ips):
            reply = json.dumps({'code': '00000', 'data': [{**row, **extra}]}).encode()
            return bitget.verifies_spot_key(reply, subaccount_uid='123',
                                           key_sha256=sha256(b'public_fixture').hexdigest(),
                                           expected_egress_ips=expected)

        self.assertTrue(verify({'ipList': ['2001:0DB8::1', '192.0.2.10']}))
        self.assertFalse(verify({}))
        for observed in ([], ['192.0.2.10'], [*ips, '192.0.2.11'], ['192.0.2.10'] * 2,
                         ['192.0.2.11', ips[1]], ['192.0.2.0/24', ips[1]],
                         [ips[0], '2001:db8::1%1']):
            with self.subTest(observed=observed):
                self.assertFalse(verify({'ipList': observed}))
        for expected in ((), list(ips), (ips[0], ips[0]), ('example.invalid', ips[1])):
            with self.subTest(expected=expected):
                self.assertFalse(verify({'ipList': list(ips)}, expected))

    def test_only_matching_spot_key_evidence_reaches_public_status(self):
        subject = 'a' * 64
        payload = {'subAccountUid': '123'}
        request = {
            'protocol': 'imortal-egress-request-v1', 'route': bitget.ROUTE,
            'origin': bitget.ORIGIN, 'method': 'GET', 'path': bitget.PATH,
            'classification': 'private-user', 'payload_digest': digest(payload),
            'subject_digest': subject, 'policy_digest': 'c' * 64,
        }
        bundle = {'request': request, 'payload': payload, 'challenge': {},
                  'root_receipt': {}, 'disclosure_receipt': {}}
        reads = []

        def unused(*args, **kwargs):
            self.fail('credential or clock callback executed')

        def prepare(*args):
            reads.append('registry')
            return bundle

        refs = [f'00000000-0000-0000-0000-{n:012d}' for n in range(1, 6)]
        candidate = bitget.BitgetPermissionComposition(
            registry=SimpleNamespace(prepare_permission_egress=prepare, binding_for_egress=unused),
            subaccount_uid='123', key_sha256=sha256(b'public_fixture').hexdigest(),
            subject_digest=subject, clock_ms=unused, sign_headers=unused,
            main_scope=RecordScope(refs[0], refs[1], refs[2], 1, 'connection'),
            trading_scope=RecordScope(refs[0], refs[3], refs[4], 1, 'connection'),
            pins={'peer_ip': '8.8.8.8', 'certificate_sha256': 'b' * 64, 'policy_digest': 'c' * 64},
            expected_egress_ips=('192.0.2.10',),
        )
        row = {'subAccountUid': '123', 'subAccountApiKey': 'public_fixture',
               'permList': ['read', 'spot_trade'], 'ipList': ['192.0.2.10']}
        handler = candidate.handlers['bitget']
        outer = {'venue_id': 'bitget', 'action': 'exchange.permissions', 'subject_digest': subject}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        ports = dict(authority=object(), context=context, route_authority=unused,
                     disclosure=object(), inspection=object())
        broker = candidate.build_broker(**ports)
        self.assertEqual(set(broker.routes), {bitget.ROUTE})
        self.assertEqual(broker.describe(route=bitget.ROUTE, method='GET', path=bitget.PATH,
                                         payload=payload, classification='private-user',
                                         subject_digest=subject), request)
        with self.assertRaisesRegex(CustodyDenied, '^BITGET_PERMISSION_COMPOSITION_REQUIRED$'):
            candidate.build_broker(**dict(ports, inspection=None))
        with self.assertRaisesRegex(CustodyDenied, '^BITGET_PERMISSION_EVIDENCE_REQUIRED$'):
            candidate.validate_response(dict(request, policy_digest='d' * 64),
                                        {'code': '00000', 'data': [row]})

        def run(rows, operation=outer):
            def execute(*, request, payload, parent_authorize, **receipts):
                self.assertTrue(parent_authorize())
                self.assertTrue(candidate.validate_request(request, payload))
                return candidate.validate_response(request, {'code': '00000', 'data': rows})

            return handler.execute(operation, {}, egress=SimpleNamespace(execute=execute),
                                   authorize=lambda: True)

        self.assertEqual(run([row]), {'verified': True})
        for rows in ([row, row], [{**row, 'permList': ['spot_trade', 'transfer']}],
                     [{**row, 'subAccountApiKey': 'wrong_fixture'}],
                     [{**row, 'ipList': ['192.0.2.11']}]):
            with self.subTest(rows=rows), self.assertRaises(CustodyDenied):
                run(rows)
        with self.assertRaises(CustodyDenied):
            run([row], {**outer, 'subject_digest': 'd' * 64})
        self.assertEqual(len(reads), 5)
        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            candidate.credentials.headers_for(request, authorize=unused)
