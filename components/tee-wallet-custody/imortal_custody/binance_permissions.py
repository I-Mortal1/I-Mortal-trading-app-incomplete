"""Read-only Binance permission adapter; requires protected production composition.

HMAC credentials stay in anchored records. This module neither enrolls accounts
nor places orders. Official protocol: https://developers.binance.com/en/docs/products/spot/rest-api
Permission schema: https://developers.binance.com/en/docs/catalog/core-trading-wallet/api/rest-api/account
"""
from copy import deepcopy
import hashlib
import hmac
from ipaddress import ip_address
import re
from urllib.parse import urlencode, quote
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, digest,snapshot_public_json, snapshot_inspection_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .https_egress import HttpsRoute

ROUTE = 'binance-key-permissions'
ORIGIN = 'https://api.binance.com'
PATH = '/sapi/v1/account/apiRestrictions'
WINDOW = 5000


REQUIRED_FALSE = ('enableWithdrawals', 'enableInternalTransfer', 'permitsUniversalTransfer',
                  'enableMargin', 'enableFutures', 'enableVanillaOptions',
                  'enablePortfolioMarginTrading', 'enableFixApiTrade', 'enableFixReadOnly')


def trade_only(response):
    try:response=snapshot_public_json(response)
    except Exception:return False
    return (type(response) is dict and response.get('ipRestrict') is True
            and response.get('enableReading') is True
            and response.get('enableSpotAndMarginTrading') is True
            and all(response.get(name) is False for name in REQUIRED_FALSE)
            and not any(name in response for name in ('code', 'msg'))
            and all(not name.startswith(('enable', 'permits'))
                    or name in ('enableReading', 'enableSpotAndMarginTrading')
                    or value is False for name, value in response.items()))


def _literal_ips(items):
    if type(items) is not list or not items:
        raise ValueError()
    addresses = set()
    for item in items:
        if type(item) is not str or len(item) > 45 or '%' in item:
            raise ValueError()
        addresses.add(ip_address(item))
    if len(addresses) != len(items):
        raise ValueError()
    return addresses


def require_binance_broker_ip_readback(reply, *, http_status, expected_subaccount,
                                       expected_key_sha256, expected_egress_ips):
    """Verify the allowlist from the authenticated broker subaccount lookup.

    Protected transport must bind the response to the exact broker query.
    The response establishes no permission or eligibility for ordinary keys.
    """
    try:
        fields = {'subaccountId', 'ipRestrict', 'apikey', 'ipList', 'updateTime'}
        if (type(http_status) is not int or http_status != 200
                or type(expected_subaccount) is not str
                or re.fullmatch(r'[1-9][0-9]{0,31}', expected_subaccount) is None
                or type(expected_key_sha256) is not str
                or re.fullmatch(r'[0-9a-f]{64}', expected_key_sha256) is None
                or type(reply) is not dict or len(reply) != len(fields)
                or any(type(field) is not str for field in reply) or set(reply) != fields
                or type(reply['subaccountId']) is not str or reply['subaccountId'] != expected_subaccount
                or reply['ipRestrict'] is not True
                or type(reply['updateTime']) is not int or reply['updateTime'] <= 0):
            raise ValueError()
        key = reply['apikey']
        if (type(key) is not str or not 16 <= len(key) <= 256 or re.fullmatch(r'[A-Za-z0-9_-]+', key) is None
                or not hmac.compare_digest(hashlib.sha256(key.encode('ascii')).hexdigest(), expected_key_sha256)
                or _literal_ips(reply['ipList']) != _literal_ips(expected_egress_ips)):
            raise ValueError()
    except Exception:
        raise CustodyDenied('BINANCE_BROKER_IP_READBACK_REQUIRED') from None


def candidate_permission_route(*, peer_ip, certificate_sha256, policy_digest):
    return HttpsRoute(origin=ORIGIN, peer_ip=peer_ip,
                      certificate_sha256=certificate_sha256, policy_digest=policy_digest,
                      operations=frozenset({('GET', PATH)}),
                      classifications=frozenset({'private-user'}),
                      credential_headers=frozenset({'x-mbx-apikey'}),
                      query_fields=frozenset({'timestamp', 'recvWindow'}),
                      query_auth='binance-permissions-hmac-v1',
                      response_limit=32768)


def permission_request(request, payload):
    try:request,payload=snapshot_public_json([request,payload])
    except Exception:return False
    return (type(request) is dict and request.get('protocol') == 'imortal-egress-request-v1'
            and request.get('route') == ROUTE and request.get('origin') == ORIGIN
            and request.get('method') == 'GET' and request.get('path') == PATH
            and request.get('classification') == 'private-user'
            and type(payload) is dict and set(payload) == {'timestamp', 'recvWindow'}
            and payload['recvWindow'] == '5000' and type(payload['timestamp']) is str
            and re.fullmatch(r'[1-9][0-9]{0,19}', payload['timestamp']) is not None
            and request.get('payload_digest') == digest(payload))


class BinancePermissionCredentials:
    def __init__(self, *, records, registry, clock_ms):
        if (not isinstance(records, AnchoredPrivateRecordRepository)
                or not callable(getattr(registry, 'binding_for_egress', None))
                or not callable(getattr(registry, 'is_current', None)) or not callable(clock_ms)):
            raise CustodyDenied('BINANCE_PROTECTED_CREDENTIALS_REQUIRED')
        self.records, self.registry, self.clock_ms = records, registry, clock_ms

    def signed_query_for(self, request, payload, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request, payload = deepcopy((request, payload))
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
                    or binding['payload'] != payload
                    or binding['credential_scope'].purpose != 'connection'):
                raise ValueError()
            timestamp = binding['timestamp_ms']
            if binding['payload']['timestamp'] != str(timestamp):
                raise ValueError()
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
                    or credential['protocol'] != 'imortal-binance-hmac-credential-v1'
                    or any(type(credential[k]) is not str
                           or re.fullmatch(r'[A-Za-z0-9_-]{16,256}', credential[k]) is None
                           for k in ('api_key', 'api_secret'))):
                raise ValueError()
            # HMAC signs exactly the encoded query sent by the pinned transport.
            message = urlencode(sorted(payload.items()), quote_via=quote).encode('ascii')
            signature = hmac.new(credential['api_secret'].encode('ascii'), message, hashlib.sha256).hexdigest()
            current(); fresh()
            return {'headers': {'x-mbx-apikey': credential['api_key']}, 'signature': signature}
        except Exception:
            raise CustodyDenied('BINANCE_CREDENTIAL_RELEASE_DENIED') from None


class BinancePermissionHandler:
    def __init__(self, *, registry):
        if not callable(getattr(registry, 'prepare_permission_egress', None)):
            raise CustodyDenied('BINANCE_PERMISSION_POLICY_REQUIRED')
        self.registry = registry

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (request['venue_id'] != 'binance'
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
                    or type(response.get('enableReading')) is not bool
                    or type(response.get('enableSpotAndMarginTrading')) is not bool
                    or 'code' in response or 'msg' in response):
                raise ValueError()
            if request['action'] == 'exchange.probe':
                return {'authenticated': True, 'permissionVerificationRequired': True}
            if not trade_only(response):
                raise ValueError()
            return {'verified': True}
        except Exception:
            raise CustodyDenied('BINANCE_PERMISSION_VERIFICATION_REQUIRED') from None
