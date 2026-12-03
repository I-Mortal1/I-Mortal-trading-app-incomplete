"""Read-only OKX account configuration projection inside the protected runtime."""
import re

from .common import CustodyDenied, digest, snapshot_public_json, strict_json
from .https_egress import HttpsRoute
from .treasury_jit import require_accepted_treasury_jit_signing

ROUTE = 'okx-read-only-account-config'
ORIGIN = 'https://www.okx.com'
ACCOUNT_CONFIG_PATH = '/api/v5/account/config'
RESPONSE_LIMIT = 32768
_CREDENTIAL_HEADERS = frozenset({'ok-access-key', 'ok-access-sign',
                                 'ok-access-timestamp', 'ok-access-passphrase'})
_DIGEST = re.compile(r'[0-9a-f]{64}')
_UID = re.compile(r'[1-9][0-9]{0,31}')


def candidate_okx_read_route(*, peer_ip, certificate_sha256, policy_digest):
    return HttpsRoute(
        origin=ORIGIN, peer_ip=peer_ip, certificate_sha256=certificate_sha256,
        policy_digest=policy_digest, operations=frozenset({('GET', ACCOUNT_CONFIG_PATH)}),
        classifications=frozenset({'private-user'}),
        credential_headers=_CREDENTIAL_HEADERS,
        response_limit=RESPONSE_LIMIT,
    )


def _matches_read_only_account(envelope, expected_uid):
    if (type(expected_uid) is not str or _UID.fullmatch(expected_uid) is None
            or type(envelope) is not dict or set(envelope) != {'code', 'msg', 'data'}
            or envelope['code'] != '0' or envelope['msg'] != ''
            or type(envelope['data']) is not list or len(envelope['data']) != 1):
        return False
    account = envelope['data'][0]
    return (type(account) is dict and account.get('uid') == expected_uid
            and account.get('perm') == 'read_only')


def require_okx_read_only_account(response, *, expected_uid):
    """Verify the enrolled account and exact read-only grant without returning its UID."""
    try:
        if type(response) is not bytes or not 0 < len(response) <= RESPONSE_LIMIT:
            raise ValueError()
        envelope = strict_json(response.decode('utf-8', errors='strict'))
        if not _matches_read_only_account(envelope, expected_uid):
            raise ValueError()
        return True
    except Exception:
        raise CustodyDenied('OKX_READ_ONLY_PERMISSION_REQUIRED') from None


def _matches_request(request, subject_digest):
    return (type(request) is dict and type(subject_digest) is str
            and _DIGEST.fullmatch(subject_digest) is not None and subject_digest != '0' * 64
            and request.get('protocol') == 'imortal-egress-request-v1'
            and request.get('route') == ROUTE and request.get('origin') == ORIGIN
            and request.get('method') == 'GET' and request.get('path') == ACCOUNT_CONFIG_PATH
            and request.get('classification') == 'private-user'
            and request.get('subject_digest') == subject_digest
            and request.get('payload_digest') == digest({}))


def project_okx_read_permission(request, response, *, subject_digest, expected_uid):
    """Project a public status from a protected, subject-bound HTTPS read."""
    try:
        request, response = snapshot_public_json([request, response])
        if (not _matches_request(request, subject_digest)
                or not _matches_read_only_account(response, expected_uid)):
            raise ValueError()
        return {'verified': True, 'readOnly': True}
    except Exception:
        raise CustodyDenied('OKX_READ_ONLY_PERMISSION_REQUIRED') from None


class OkxReadPermissionHandler:
    """Invoke only the protected broker's account-configuration read."""

    def __init__(self, *, prepare_permission_egress):
        if not callable(prepare_permission_egress):
            raise CustodyDenied('OKX_READ_ONLY_PERMISSION_REQUIRED')
        self._prepare = prepare_permission_egress

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (type(request) is not dict or request.get('venue_id') != 'okx'
                    or request.get('action') != 'exchange.read-permissions'):
                raise ValueError()
            subject = request.get('subject_digest')
            if type(subject) is not str or _DIGEST.fullmatch(subject) is None or subject == '0' * 64:
                raise ValueError()
            if authorize() is not True:
                raise ValueError()
            bundle = snapshot_public_json(self._prepare(request, intent))
            if (type(bundle) is not dict
                    or set(bundle) != {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}
                    or bundle['payload'] != {} or not _matches_request(bundle['request'], subject)
                    or authorize() is not True):
                raise ValueError()
            result = snapshot_public_json(egress.execute(**bundle, parent_authorize=authorize))
            if (type(result) is not dict or set(result) != {'verified', 'readOnly'}
                    or result['verified'] is not True or result['readOnly'] is not True
                    or authorize() is not True):
                raise ValueError()
            return {'verified': True, 'readOnly': True}
        except Exception:
            raise CustodyDenied('OKX_READ_ONLY_PERMISSION_REQUIRED') from None


class OkxReadPermissionCredentials:
    """Delegate exact request authentication to the accepted protected signing port."""

    def __init__(self, *, subject_digest, authenticate):
        if (type(subject_digest) is not str or _DIGEST.fullmatch(subject_digest) is None
                or subject_digest == '0' * 64 or not callable(authenticate)):
            raise CustodyDenied('OKX_READ_ONLY_PERMISSION_REQUIRED')
        self._subject_digest = subject_digest
        self._authenticate = authenticate

    def headers_for(self, request, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request = snapshot_public_json(request)
            if not _matches_request(request, self._subject_digest) or authorize() is not True:
                raise ValueError()
            headers = self._authenticate(dict(request), authorize=authorize)
            if (type(headers) is not dict or any(type(key) is not str for key in headers)
                    or set(headers) != _CREDENTIAL_HEADERS
                    or any(type(value) is not str or not 1 <= len(value) <= 256
                           or any(not 32 <= ord(char) <= 126 for char in value)
                           for value in headers.values())
                    or authorize() is not True):
                raise ValueError()
            return dict(headers)
        except Exception:
            raise CustodyDenied('OKX_READ_ONLY_PERMISSION_REQUIRED') from None
