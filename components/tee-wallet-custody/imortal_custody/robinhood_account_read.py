"""Verify a Robinhood Crypto account read without inferring its key permissions."""
import re

from .common import CustodyDenied, digest, snapshot_public_json, strict_json
from .https_egress import HttpsRoute
from .treasury_jit import require_accepted_treasury_jit_signing

ROUTE = 'robinhood-account-read-v2'
ORIGIN = 'https://trading.robinhood.com'
ACCOUNT_PATH = '/api/v2/crypto/trading/accounts/'
RESPONSE_LIMIT = 32768
_CREDENTIAL_HEADERS = frozenset({'x-api-key', 'x-signature', 'x-timestamp'})
_DIGEST = re.compile(r'[0-9a-f]{64}')
_ACCOUNT_NUMBER = re.compile(r'[A-Za-z0-9-]{1,64}')


def candidate_robinhood_account_read_route(*, peer_ip, certificate_sha256, policy_digest):
    return HttpsRoute(
        origin=ORIGIN, peer_ip=peer_ip, certificate_sha256=certificate_sha256,
        policy_digest=policy_digest, operations=frozenset({('GET', ACCOUNT_PATH)}),
        classifications=frozenset({'private-user'}),
        credential_headers=_CREDENTIAL_HEADERS,
        response_limit=RESPONSE_LIMIT,
    )


def _verify_account(envelope, expected_account):
    if (type(expected_account) is not str or _ACCOUNT_NUMBER.fullmatch(expected_account) is None
            or type(envelope) is not dict or set(envelope) != {'next', 'previous', 'results'}
            or envelope['next'] is not None or envelope['previous'] is not None
            or type(envelope['results']) is not list or not 1 <= len(envelope['results']) <= 32):
        raise ValueError()
    seen = set()
    active = False
    for row in envelope['results']:
        if (type(row) is not dict or type(row.get('account_number')) is not str
                or _ACCOUNT_NUMBER.fullmatch(row['account_number']) is None
                or row['account_number'] in seen):
            raise ValueError()
        seen.add(row['account_number'])
        if row['account_number'] == expected_account:
            active = row.get('status') == 'active'
    if not active:
        raise ValueError()
    return {'accountReadVerified': True}


def verify_robinhood_account_read(response, *, expected_account):
    """Accept an active enrolled account on a complete, unpaginated response."""
    try:
        if type(response) is not bytes or not 0 < len(response) <= RESPONSE_LIMIT:
            raise ValueError()
        envelope = snapshot_public_json(strict_json(response.decode('utf-8', errors='strict')))
        return _verify_account(envelope, expected_account)
    except Exception:
        raise CustodyDenied('ROBINHOOD_ACCOUNT_READ_REQUIRED') from None


def _matches_request(request, subject_digest):
    return (type(subject_digest) is str and _DIGEST.fullmatch(subject_digest) is not None
            and subject_digest != '0' * 64 and type(request) is dict
            and request.get('protocol') == 'imortal-egress-request-v1'
            and request.get('route') == ROUTE and request.get('origin') == ORIGIN
            and request.get('method') == 'GET' and request.get('path') == ACCOUNT_PATH
            and request.get('classification') == 'private-user'
            and request.get('subject_digest') == subject_digest
            and request.get('payload_digest') == digest({}))


def project_robinhood_account_read(request, response, *, subject_digest, expected_account):
    """Project only the status of the exact protected account request."""
    try:
        request, response = snapshot_public_json([request, response])
        if not _matches_request(request, subject_digest):
            raise ValueError()
        return _verify_account(response, expected_account)
    except Exception:
        raise CustodyDenied('ROBINHOOD_ACCOUNT_READ_REQUIRED') from None


class RobinhoodAccountReadHandler:
    """Only the protected broker may authenticate and execute the account read."""

    def __init__(self, *, prepare_account_egress):
        if not callable(prepare_account_egress):
            raise CustodyDenied('ROBINHOOD_ACCOUNT_READ_REQUIRED')
        self._prepare = prepare_account_egress

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (type(request) is not dict or request.get('venue_id') != 'robinhood'
                    or request.get('action') != 'exchange.account-read'):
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
            if (type(result) is not dict or set(result) != {'accountReadVerified'}
                    or result['accountReadVerified'] is not True or authorize() is not True):
                raise ValueError()
            return {'accountReadVerified': True}
        except Exception:
            raise CustodyDenied('ROBINHOOD_ACCOUNT_READ_REQUIRED') from None


class RobinhoodAccountReadCredentials:
    """Delegate the fixed v2 account read to a protected authentication port."""

    def __init__(self, *, subject_digest, authenticate):
        if (type(subject_digest) is not str or _DIGEST.fullmatch(subject_digest) is None
                or subject_digest == '0' * 64 or not callable(authenticate)):
            raise CustodyDenied('ROBINHOOD_ACCOUNT_READ_REQUIRED')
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
            raise CustodyDenied('ROBINHOOD_ACCOUNT_READ_REQUIRED') from None
