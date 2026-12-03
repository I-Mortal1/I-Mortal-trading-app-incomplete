import json
import unittest
from types import SimpleNamespace

from imortal_custody.common import CustodyDenied, digest
from imortal_custody.okx_read_permissions import (
    ACCOUNT_CONFIG_PATH, OkxReadPermissionCredentials, OkxReadPermissionHandler, ORIGIN, RESPONSE_LIMIT, ROUTE, project_okx_read_permission,
    require_okx_read_only_account,
)


class OkxReadPermissionsTests(unittest.TestCase):
    def test_grant_must_be_read_only_and_match_the_enrolled_uid(self):
        def response(**patch):
            row = {'uid': '123', 'perm': 'read_only', **patch}
            return json.dumps({'code': '0', 'msg': '', 'data': [row]}).encode()

        self.assertTrue(require_okx_read_only_account(response(), expected_uid='123'))
        for denied in (response(uid='456'), response(perm='read_only,trade'),
                       response(perm='read_only,withdraw'), response(perm='read_only,read_only'),
                       b'{"code":"0","msg":"","data":[{"uid":"123","perm":"trade","perm":"read_only"}]}',
                       b' ' * (RESPONSE_LIMIT + 1)):
            with self.subTest(denied=denied[:120]), self.assertRaisesRegex(
                    CustodyDenied, '^OKX_READ_ONLY_PERMISSION_REQUIRED$'):
                require_okx_read_only_account(denied, expected_uid='123')


    def test_projection_checks_exact_protected_request(self):
        subject = 'a' * 64
        request = {'protocol': 'imortal-egress-request-v1', 'route': ROUTE, 'origin': ORIGIN,
                   'method': 'GET', 'path': ACCOUNT_CONFIG_PATH, 'classification': 'private-user',
                   'subject_digest': subject, 'payload_digest': digest({})}
        response = {'code': '0', 'msg': '', 'data': [{'uid': '123', 'perm': 'read_only'}]}
        self.assertEqual(project_okx_read_permission(request, response, subject_digest=subject,
                                                    expected_uid='123'), {'verified': True, 'readOnly': True})
        for change in ({'subject_digest': 'b' * 64}, {'path': '/api/v5/account/balance'},
                       {'method': 'POST'}, {'payload_digest': digest({'uid': '123'})}):
            with self.subTest(change=change), self.assertRaises(CustodyDenied):
                project_okx_read_permission(dict(request, **change), response,
                                            subject_digest=subject, expected_uid='123')


    def test_handler_rejects_request_substitution_before_broker(self):
        subject = 'a' * 64
        request = {'venue_id': 'okx', 'action': 'exchange.read-permissions', 'subject_digest': subject}
        wire = {'protocol': 'imortal-egress-request-v1', 'route': ROUTE, 'origin': ORIGIN,
                'method': 'GET', 'path': ACCOUNT_CONFIG_PATH, 'classification': 'private-user',
                'subject_digest': subject, 'payload_digest': digest({})}
        bundle = {'request': wire, 'payload': {}, 'challenge': {}, 'root_receipt': {},
                  'disclosure_receipt': {}}
        calls = []

        def forbidden(*args, **kwargs):
            calls.append('called')
            raise RuntimeError('unexpected callback')

        blocked = OkxReadPermissionHandler(prepare_permission_egress=forbidden)
        for invalid in (None, '0' * 64, 'A' * 64, 'a' * 63):
            with self.subTest(subject=invalid), self.assertRaisesRegex(CustodyDenied, '^OKX_READ_ONLY_PERMISSION_REQUIRED$'):
                blocked.execute(dict(request, subject_digest=invalid), {}, egress=None, authorize=forbidden)
        self.assertEqual(calls, [])

        def execute(*, parent_authorize, **supplied):
            self.assertEqual(supplied, bundle)
            self.assertTrue(parent_authorize())
            return {'verified': True, 'readOnly': True}

        handler = OkxReadPermissionHandler(prepare_permission_egress=lambda *_: bundle)
        self.assertEqual(handler.execute(request, {}, egress=SimpleNamespace(execute=execute),
                                         authorize=lambda: True), {'verified': True, 'readOnly': True})
        for change in ({'subject_digest': 'b' * 64}, {'path': '/api/v5/account/balance'}):
            bad = dict(bundle, request=dict(wire, **change))
            handler = OkxReadPermissionHandler(prepare_permission_egress=lambda *_: bad)
            with self.assertRaisesRegex(CustodyDenied, '^OKX_READ_ONLY_PERMISSION_REQUIRED$'):
                handler.execute(request, {}, authorize=lambda: True,
                                egress=SimpleNamespace(execute=lambda **_: self.fail('broker reached')))

        with self.assertRaisesRegex(CustodyDenied, '^OKX_READ_ONLY_PERMISSION_REQUIRED$'):
            OkxReadPermissionHandler(prepare_permission_egress=lambda *_: self.fail('trading request reached egress')).execute(
                dict(request, action='exchange.permissions'), {}, egress=None, authorize=lambda: True,
            )


    def test_credential_path_denies_before_request_or_signing_port_access(self):
        port = OkxReadPermissionCredentials(
            subject_digest='a' * 64, authenticate=lambda *_args, **_kwargs: self.fail('signing port reached'),
        )
        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            port.headers_for(None, authorize=lambda: self.fail('authority callback reached'))
