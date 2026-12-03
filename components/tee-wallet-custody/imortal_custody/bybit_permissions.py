"""Read-only Bybit permission adapter; requires protected production composition.

HMAC credentials stay in anchored records. This module neither enrolls accounts
nor places orders. Official protocol: https://bybit-exchange.github.io/docs/v5/guide
Permission schema: https://bybit-exchange.github.io/docs/v5/user/apikey-info
"""
from copy import deepcopy
import hashlib
import hmac
from ipaddress import ip_address
import re
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, digest, snapshot_public_json, snapshot_inspection_json
from .https_egress import HttpsRoute

ROUTE = 'bybit-key-permissions'
ORIGIN = 'https://api.bybit.com'
PATH = '/v5/user/query-api'
WINDOW = 5000


def trade_only(response):
    try:
        result = response['result']
        permissions = result['permissions']
        return (type(response['retCode']) is int and response['retCode'] == 0
                and type(result['readOnly']) is int and result['readOnly'] == 0
                and type(permissions) is dict
                and permissions.get('Spot') == ['SpotTrade']
                and permissions.get('Wallet') == []
                and all(type(values) is list and (group == 'Spot' or values == [])
                        for group, values in permissions.items())
                and result.get('isFixApi') is False)
    except Exception:
        return False


def _literal_ips(value):
    if type(value) is not list or not value:
        raise ValueError()
    addresses = set()
    for item in value:
        if type(item) is not str or len(item) > 45 or '%' in item:
            raise ValueError()
        addresses.add(ip_address(item))
    if len(addresses) != len(value):
        raise ValueError()
    return addresses


def _permission_identity(value):
    value = snapshot_public_json(value)
    if (type(value) is not dict or set(value) != {'keySha256', 'userId', 'egressIps'}
            or type(value['keySha256']) is not str
            or re.fullmatch(r'[0-9a-f]{64}', value['keySha256']) is None or value['keySha256'] == '0' * 64
            or type(value['userId']) is not int or value['userId'] <= 0):
        raise ValueError()
    return value['keySha256'], value['userId'], _literal_ips(value['egressIps'])


def _matches_permission_identity(response, identity):
    key_sha256, user_id, egress_ips = identity
    result = response['result']
    key = result.get('apiKey')
    return (type(key) is str and 16 <= len(key) <= 256 and re.fullmatch(r'[A-Za-z0-9_-]+', key) is not None
            and hmac.compare_digest(hashlib.sha256(key.encode('ascii')).hexdigest(), key_sha256)
            and type(result.get('userID')) is int and result['userID'] == user_id
            and _literal_ips(result.get('ips')) == egress_ips)


def candidate_permission_route(*, peer_ip, certificate_sha256, policy_digest):
    return HttpsRoute(origin=ORIGIN, peer_ip=peer_ip,
                      certificate_sha256=certificate_sha256, policy_digest=policy_digest,
                      operations=frozenset({('GET', PATH)}),
                      classifications=frozenset({'private-user'}),
                      credential_headers=frozenset({'x-bapi-api-key', 'x-bapi-sign',
                                                   'x-bapi-timestamp', 'x-bapi-recv-window'}),
                      response_limit=32768)


def permission_request(request, payload):
    return (type(request) is dict and request.get('protocol') == 'imortal-egress-request-v1'
            and request.get('route') == ROUTE and request.get('origin') == ORIGIN
            and request.get('method') == 'GET' and request.get('path') == PATH
            and request.get('classification') == 'private-user'
            and type(payload) is dict and payload == {}
            and request.get('payload_digest') == digest(payload))


class BybitPermissionCredentials:
    def __init__(self, *, records, registry, clock_ms):
        if (not isinstance(records, AnchoredPrivateRecordRepository)
                or not callable(getattr(registry, 'binding_for_egress', None))
                or not callable(getattr(registry, 'is_current', None)) or not callable(clock_ms)):
            raise CustodyDenied('BYBIT_PROTECTED_CREDENTIALS_REQUIRED')
        self.records, self.registry, self.clock_ms = records, registry, clock_ms

    def headers_for(self, request, *, authorize):
        try:
            request = snapshot_public_json(request)
            if type(request) is not dict:
                raise ValueError()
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
                    or set(credential) != {'protocol', 'api_key', 'api_secret'}
                    or credential['protocol'] != 'imortal-bybit-hmac-credential-v1'
                    or any(type(credential[k]) is not str
                           or re.fullmatch(r'[A-Za-z0-9_-]{16,256}', credential[k]) is None
                           for k in ('api_key', 'api_secret'))):
                raise ValueError()
            # Empty GET query; timestamp/window originate in the protected registry.
            message = f"{timestamp}{credential['api_key']}{WINDOW}".encode('ascii')
            signature = hmac.new(credential['api_secret'].encode('ascii'), message, hashlib.sha256).hexdigest()
            current(); fresh()
            return {'x-bapi-api-key': credential['api_key'], 'x-bapi-sign': signature,
                    'x-bapi-timestamp': str(timestamp), 'x-bapi-recv-window': str(WINDOW)}
        except Exception:
            raise CustodyDenied('BYBIT_CREDENTIAL_RELEASE_DENIED') from None


class BybitPermissionHandler:
    def __init__(self, *, registry):
        if not callable(getattr(registry, 'prepare_permission_egress', None)):
            raise CustodyDenied('BYBIT_PERMISSION_POLICY_REQUIRED')
        self.registry = registry

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (request['venue_id'] != 'bybit'
                    or request['action'] not in ('exchange.probe', 'exchange.permissions')
                    or authorize() is not True):
                raise ValueError()
            def current_identity():
                # The protected registry supplies enrollment and policy for the exact subject.
                return _permission_identity(self.registry.permission_identity_for(deepcopy(request)))

            identity = current_identity() if request['action'] == 'exchange.permissions' else None
            bundle = snapshot_public_json(self.registry.prepare_permission_egress(deepcopy(request), deepcopy(intent)))
            if (type(bundle) is not dict
                    or set(bundle) != {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}
                    or not permission_request(bundle['request'], bundle['payload'])
                    or bundle['request'].get('subject_digest') != request['subject_digest']
                    or authorize() is not True):
                raise ValueError()
            response = snapshot_inspection_json(egress.execute(**bundle, parent_authorize=authorize))
            if (authorize() is not True or type(response) is not dict
                    or type(response.get('retCode')) is not int or response['retCode'] != 0
                    or type(response.get('result')) is not dict):
                raise ValueError()
            if request['action'] == 'exchange.probe':
                return {'authenticated': True, 'permissionVerificationRequired': True}
            if (not trade_only(response) or not _matches_permission_identity(response, identity)
                    or current_identity() != identity or authorize() is not True):
                raise ValueError()
            return {'verified': True}
        except Exception:
            raise CustodyDenied('BYBIT_PERMISSION_VERIFICATION_REQUIRED') from None
