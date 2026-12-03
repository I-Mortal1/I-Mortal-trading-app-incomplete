import json
import unittest
from types import SimpleNamespace

from imortal_custody.common import CustodyDenied, digest
from imortal_custody.robinhood_account_read import (
    ACCOUNT_PATH, ORIGIN, ROUTE, RobinhoodAccountReadCredentials, RobinhoodAccountReadHandler, project_robinhood_account_read, verify_robinhood_account_read,
)


class RobinhoodAccountReadTests(unittest.TestCase):
    def test_account_read_never_projects_account_details_or_key_permissions(self):
        row = {'account_number': 'acct-123', 'status': 'active', 'buying_power': '100.00'}
        envelope = {'next': None, 'previous': None, 'results': [row]}
        def verify(value):
            return verify_robinhood_account_read(json.dumps(value).encode(), expected_account='acct-123')

        self.assertEqual(verify(envelope), {'accountReadVerified': True})
        for denied in (dict(envelope, results=[dict(row, account_number='acct-456')]),
                       dict(envelope, results=[dict(row, status='inactive')]),
                       dict(envelope, results=[row, row]), dict(envelope, next='untrusted-cursor')):
            with self.subTest(denied=denied), self.assertRaisesRegex(
                    CustodyDenied, '^ROBINHOOD_ACCOUNT_READ_REQUIRED$'):
                verify(denied)


    def test_projection_checks_exact_subject_and_read_request(self):
        subject = 'a' * 64
        request = {'protocol': 'imortal-egress-request-v1', 'route': ROUTE, 'origin': ORIGIN,
                   'method': 'GET', 'path': ACCOUNT_PATH, 'classification': 'private-user',
                   'subject_digest': subject, 'payload_digest': digest({})}
        response = {'next': None, 'previous': None,
                    'results': [{'account_number': 'acct-123', 'status': 'active'}]}
        self.assertEqual(project_robinhood_account_read(request, response, subject_digest=subject,
                                                       expected_account='acct-123'),
                         {'accountReadVerified': True})
        for patch in ({'subject_digest': 'b' * 64}, {'method': 'POST'},
                      {'path': '/api/v2/crypto/trading/orders/'},
                      {'payload_digest': digest({'cursor': 'next'})}):
            with self.subTest(patch=patch), self.assertRaises(CustodyDenied):
                project_robinhood_account_read(dict(request, **patch), response,
                                               subject_digest=subject, expected_account='acct-123')


    def test_handler_admits_only_the_exact_account_read(self):
        subject = 'a' * 64
        request = {'venue_id': 'robinhood', 'action': 'exchange.account-read', 'subject_digest': subject}
        wire = {'protocol': 'imortal-egress-request-v1', 'route': ROUTE, 'origin': ORIGIN,
                'method': 'GET', 'path': ACCOUNT_PATH, 'classification': 'private-user',
                'subject_digest': subject, 'payload_digest': digest({})}
        bundle = {'request': wire, 'payload': {}, 'challenge': {}, 'root_receipt': {},
                  'disclosure_receipt': {}}

        calls = []

        def forbidden(*args, **kwargs):
            calls.append('called')
            raise RuntimeError('unexpected callback')

        blocked = RobinhoodAccountReadHandler(prepare_account_egress=forbidden)
        for invalid in (None, '0' * 64, 'A' * 64, 'a' * 63):
            with self.subTest(subject=invalid), self.assertRaisesRegex(CustodyDenied, '^ROBINHOOD_ACCOUNT_READ_REQUIRED$'):
                blocked.execute(dict(request, subject_digest=invalid), {}, egress=None, authorize=forbidden)
        self.assertEqual(calls, [])

        def execute(*, parent_authorize, **supplied):
            self.assertEqual(supplied, bundle)
            self.assertTrue(parent_authorize())
            return {'accountReadVerified': True}

        handler = RobinhoodAccountReadHandler(prepare_account_egress=lambda *_: bundle)
        self.assertEqual(handler.execute(request, {}, egress=SimpleNamespace(execute=execute),
                                         authorize=lambda: True), {'accountReadVerified': True})
        for action in ('exchange.order', 'exchange.permissions'):
            with self.assertRaisesRegex(CustodyDenied, '^ROBINHOOD_ACCOUNT_READ_REQUIRED$'):
                handler.execute(dict(request, action=action), {}, egress=None, authorize=lambda: True)

        wrong = dict(bundle, request=dict(wire, subject_digest='b' * 64))
        handler = RobinhoodAccountReadHandler(prepare_account_egress=lambda *_: wrong)
        with self.assertRaisesRegex(CustodyDenied, '^ROBINHOOD_ACCOUNT_READ_REQUIRED$'):
            handler.execute(request, {}, authorize=lambda: True,
                            egress=SimpleNamespace(execute=lambda **_: self.fail('broker reached')))


    def test_credential_gate_denies_before_signing_or_authority(self):
        credentials = RobinhoodAccountReadCredentials(
            subject_digest='a' * 64, authenticate=lambda *_args, **_kwargs: self.fail('signer reached'),
        )
        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            credentials.headers_for(None, authorize=lambda: self.fail('authority reached'))
