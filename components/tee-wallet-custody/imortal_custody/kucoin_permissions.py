"""Read-only Kucoin permission adapter; requires protected production composition.

HMAC credentials stay in anchored records. This module neither enrolls accounts
nor places orders. Official protocol: https://www.kucoin.com/docs-new/authentication
Permission schema: https://www.kucoin.com/docs-new/rest/account-info/account-funding/get-apikey-info
"""
from copy import deepcopy
import base64
import hashlib
import hmac
import re
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, digest, snapshot_public_json, snapshot_inspection_json
from .https_egress import HttpsRoute

ROUTE = 'kucoin-key-permissions'
ORIGIN = 'https://api.kucoin.com'
PATH = '/api/v1/user/api-key'
WINDOW = 5000


def trade_only(response):
    try:
        data = response['data']
        raw = data['permission']
        if type(raw) is not str or len(raw) > 512:
            return False
        permissions = [value.strip() for value in raw.split(',')]
        return (response['code'] == '200000' and type(data['apiVersion']) is int
                and data['apiVersion'] == 2 and len(permissions) == 2
                and set(permissions) == {'General', 'Spot'})
    except Exception:
        return False


def candidate_permission_route(*, peer_ip, certificate_sha256, policy_digest):
    return HttpsRoute(origin=ORIGIN, peer_ip=peer_ip,
                      certificate_sha256=certificate_sha256, policy_digest=policy_digest,
                      operations=frozenset({('GET', PATH)}),
                      classifications=frozenset({'private-user'}),
                      credential_headers=frozenset({'kc-api-key', 'kc-api-sign', 'kc-api-timestamp',
                                                   'kc-api-passphrase', 'kc-api-key-version'}),
                      response_limit=32768)


def permission_request(request, payload):
    return (type(request) is dict and request.get('protocol') == 'imortal-egress-request-v1'
            and request.get('route') == ROUTE and request.get('origin') == ORIGIN
            and request.get('method') == 'GET' and request.get('path') == PATH
            and request.get('classification') == 'private-user'
            and type(payload) is dict and payload == {}
            and request.get('payload_digest') == digest(payload))


class KucoinPermissionCredentials:
    def __init__(self, *, records, registry, clock_ms):
        if (not isinstance(records, AnchoredPrivateRecordRepository)
                or not callable(getattr(registry, 'binding_for_egress', None))
                or not callable(getattr(registry, 'is_current', None)) or not callable(clock_ms)):
            raise CustodyDenied('KUCOIN_PROTECTED_CREDENTIALS_REQUIRED')
        self.records, self.registry, self.clock_ms = records, registry, clock_ms

    def headers_for(self, request, *, authorize):
        try:
            request = snapshot_public_json(request)
            def current():
                if (authorize() is not True or self.registry.is_current(deepcopy(request)) is not True
                        or authorize() is not True):
                    raise ValueError()
            current()
            binding = deepcopy(self.registry.binding_for_egress(deepcopy(request)))
            current()
            if (type(binding) is not dict
                    or set(binding) != {'credential_scope', 'payload', 'timestamp_ms'}
                    or not permission_request(request, binding['payload'])
                    or binding['credential_scope'].purpose != 'connection'):
                raise ValueError()
            timestamp = binding['timestamp_ms']
            def fresh():
                now = self.clock_ms()
                if (type(timestamp) is not int or timestamp <= 0 or type(now) is not int
                        or not 0 <= now - timestamp < WINDOW):
                    raise ValueError()
            fresh()
            credential = self.records.read(binding['credential_scope'])
            current(); fresh()
            if (type(credential) is not dict
                    or set(credential) != {'protocol', 'api_key', 'api_secret', 'passphrase', 'api_version'}
                    or credential['protocol'] != 'imortal-kucoin-hmac-credential-v1'
                    or credential['api_version'] != '2'
                    or type(credential['passphrase']) is not str
                    or not 1 <= len(credential['passphrase']) <= 256
                    or any(ord(c) < 32 or ord(c) > 126 for c in credential['passphrase'])
                    or any(type(credential[k]) is not str
                           or re.fullmatch(r'[A-Za-z0-9_-]{16,256}', credential[k]) is None
                           for k in ('api_key', 'api_secret'))):
                raise ValueError()
            # Version 2 HMAC profile only; legacy/v3 credentials fail closed.
            secret = credential['api_secret'].encode('ascii')
            message = f"{timestamp}GET{PATH}".encode('ascii')
            signature = base64.b64encode(hmac.new(secret, message, hashlib.sha256).digest()).decode('ascii')
            passphrase = base64.b64encode(hmac.new(secret, credential['passphrase'].encode('ascii'), hashlib.sha256).digest()).decode('ascii')
            current(); fresh()
            return {'kc-api-key': credential['api_key'], 'kc-api-sign': signature,
                    'kc-api-timestamp': str(timestamp), 'kc-api-passphrase': passphrase,
                    'kc-api-key-version': '2'}
        except Exception:
            raise CustodyDenied('KUCOIN_CREDENTIAL_RELEASE_DENIED') from None


class KucoinPermissionHandler:
    def __init__(self, *, registry):
        if not callable(getattr(registry, 'prepare_permission_egress', None)):
            raise CustodyDenied('KUCOIN_PERMISSION_POLICY_REQUIRED')
        self.registry = registry

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (request['venue_id'] != 'kucoin'
                    or request['action'] not in ('exchange.probe', 'exchange.permissions')
                    or authorize() is not True):
                raise ValueError()
            bundle = snapshot_public_json(self.registry.prepare_permission_egress(deepcopy(request), deepcopy(intent)))
            if (type(bundle) is not dict
                    or set(bundle) != {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}
                    or not permission_request(bundle['request'], bundle['payload'])
                    or bundle['request'].get('subject_digest') != request['subject_digest']
                    or authorize() is not True):
                raise ValueError()
            response = snapshot_inspection_json(egress.execute(**bundle, parent_authorize=authorize))
            if (authorize() is not True or type(response) is not dict
                    or response.get('code') != '200000'
                    or type(response.get('data')) is not dict):
                raise ValueError()
            if request['action'] == 'exchange.probe':
                return {'authenticated': True, 'permissionVerificationRequired': True}
            if not trade_only(response):
                raise ValueError()
            return {'verified': True}
        except Exception:
            raise CustodyDenied('KUCOIN_PERMISSION_VERIFICATION_REQUIRED') from None
