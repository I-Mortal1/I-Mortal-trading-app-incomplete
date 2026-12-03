"""Read-only Lbank permission adapter; requires protected production composition.

HMAC credentials stay in anchored records. This module neither enrolls accounts
nor places orders. Official protocol: https://www.lbank.com/docs/index.html
Permission schema: https://github.com/LBank-exchange/lbank-connector-python
"""
from copy import deepcopy
import hashlib
import hmac
import re
import secrets
from urllib.parse import urlencode, quote
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, digest,snapshot_public_json, snapshot_inspection_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .https_egress import HttpsRoute

ROUTE = 'lbank-key-permissions'
ORIGIN = 'https://api.lbank.info'
PATH = '/v2/supplement/api_Restrictions.do'
WINDOW = 5000


def permission_data(response):
    try:response=snapshot_public_json(response)
    except Exception:return None
    if type(response) is not dict:
        return None
    if 'result' in response or 'error_code' in response or 'data' in response:
        if (type(response.get('error_code')) is not int or response['error_code'] != 0
                or not (response.get('result') is True or response.get('result') == 'true')
                or type(response.get('data')) is not dict):
            return None
        return response['data']
    return response


def trade_only(response):
    p = permission_data(response)
    return (type(p) is dict and p.get('enableReading') is True
            and p.get('enableSpotTrading') is True and p.get('enableWithdrawals') is False
            and all(not name.startswith(('enable', 'permits'))
                    or name in ('enableReading', 'enableSpotTrading', 'enableWithdrawals')
                    or value is False for name, value in p.items()))


def candidate_permission_route(*, peer_ip, certificate_sha256, policy_digest):
    return HttpsRoute(origin=ORIGIN, peer_ip=peer_ip,
        certificate_sha256=certificate_sha256, policy_digest=policy_digest,
        operations=frozenset({('POST', PATH)}), classifications=frozenset({'private-user'}),
        credential_headers=frozenset({'timestamp', 'signature_method', 'echostr'}),
        request_encoding='form', body_auth='lbank-permissions-hmac-v1', response_limit=32768)


def permission_request(request, payload):
    try:request,payload=snapshot_public_json([request,payload])
    except Exception:return False
    return (type(request) is dict and request.get('protocol') == 'imortal-egress-request-v1'
            and request.get('route') == ROUTE and request.get('origin') == ORIGIN
            and request.get('method') == 'POST' and request.get('path') == PATH
            and request.get('classification') == 'private-user'
            and type(payload) is dict and set(payload) == {'timestamp'}
            and type(payload['timestamp']) is str
            and re.fullmatch(r'[1-9][0-9]{0,19}', payload['timestamp']) is not None
            and request.get('payload_digest') == digest(payload))


class LbankPermissionCredentials:
    def __init__(self, *, records, registry, clock_ms):
        if (not isinstance(records, AnchoredPrivateRecordRepository)
                or not callable(getattr(registry, 'binding_for_egress', None))
                or not callable(getattr(registry, 'is_current', None)) or not callable(clock_ms)):
            raise CustodyDenied('LBANK_PROTECTED_CREDENTIALS_REQUIRED')
        self.records, self.registry, self.clock_ms = records, registry, clock_ms

    def signed_form_for(self, request, payload, *, authorize):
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
                    or credential['protocol'] != 'imortal-lbank-hmac-credential-v1'
                    or any(type(credential[k]) is not str
                           or re.fullmatch(r'[A-Za-z0-9_-]{16,256}', credential[k]) is None
                           for k in ('api_key', 'api_secret'))):
                raise ValueError()
            echo = secrets.token_hex(16)
            fields = {'api_key': credential['api_key'], 'echostr': echo,
                      'signature_method': 'HmacSHA256', 'timestamp': str(timestamp)}
            message = urlencode(sorted(fields.items()), quote_via=quote).encode('ascii')
            # Protocol-required prehash; not used as a local password/storage hash.
            prepared = hashlib.md5(message, usedforsecurity=False).hexdigest().upper().encode('ascii')
            signature = hmac.new(credential['api_secret'].encode('ascii'), prepared, hashlib.sha256).hexdigest()
            current(); fresh()
            return {'headers': {'timestamp': str(timestamp), 'signature_method': 'HmacSHA256', 'echostr': echo},
                    'form': {'api_key': credential['api_key'], 'sign': signature}}
        except Exception:
            raise CustodyDenied('LBANK_CREDENTIAL_RELEASE_DENIED') from None


class LbankPermissionHandler:
    def __init__(self, *, registry):
        if not callable(getattr(registry, 'prepare_permission_egress', None)):
            raise CustodyDenied('LBANK_PERMISSION_POLICY_REQUIRED')
        self.registry = registry

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (request['venue_id'] != 'lbank'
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
                    or type(permission_data(response)) is not dict
                    or type(permission_data(response).get('enableReading')) is not bool
                    or type(permission_data(response).get('enableSpotTrading')) is not bool
                    or type(permission_data(response).get('enableWithdrawals')) is not bool):
                raise ValueError()
            if request['action'] == 'exchange.probe':
                return {'authenticated': True, 'permissionVerificationRequired': True}
            if not trade_only(response):
                raise ValueError()
            return {'verified': True}
        except Exception:
            raise CustodyDenied('LBANK_PERMISSION_VERIFICATION_REQUIRED') from None
