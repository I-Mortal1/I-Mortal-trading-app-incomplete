"""Protected Kraken spot limit-IOC execution source. No default live activation.

Requires independently current account/market/budget policy, owned-order registry,
persistent nonce reservation, exact root/disclosure receipts and protected egress.
Do not instantiate outside the attested production factory.
"""
import base64
import hashlib
import hmac
from urllib.parse import urlencode, quote
from copy import deepcopy
from datetime import datetime, timezone
from decimal import Decimal, localcontext
import re
import uuid
from .common import CustodyDenied, digest
from .https_egress import HttpsRoute
from . import kraken_permissions as permissions

ORIGIN = permissions.ORIGIN
PATHS = {'exchange.order': '/0/private/AddOrder', 'exchange.cancel': '/0/private/CancelOrder',
         'exchange.status': '/0/private/QueryOrders'}
ROUTES = {action: 'kraken-' + action.split('.')[1] for action in PATHS}
BUNDLE = {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}


def number(value, zero=False):
    if (type(value) is not str or re.fullmatch(r'(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?', value) is None):
        raise ValueError()
    result = Decimal(value)
    if result < 0 or not zero and result == 0:
        raise ValueError()
    return result


def order_id(value):
    return type(value) is str and re.fullmatch(r'[A-Z0-9]{6}-[A-Z0-9]{5}-[A-Z0-9]{6}', value) is not None


def execution_request(request, payload):
    try:
        action = next(action for action, route in ROUTES.items() if route == request['route'])
        if (request.get('protocol') != 'imortal-egress-request-v1' or request.get('origin') != ORIGIN
                or request.get('method') != 'POST' or request.get('path') != PATHS[action]
                or request.get('classification') != 'private-user' or type(payload) is not dict
                or request.get('payload_digest') != digest(payload)
                or type(payload.get('nonce')) is not str
                or re.fullmatch(r'[1-9][0-9]{0,19}', payload['nonce']) is None):
            return False
        if action == 'exchange.order':
            if (set(payload) != {'nonce', 'pair', 'type', 'ordertype', 'volume', 'price', 'cl_ord_id', 'timeinforce', 'deadline'}
                    or payload['ordertype'] != 'limit' or payload['timeinforce'] != 'IOC'
                    or payload['type'] not in ('buy', 'sell')
                    or type(payload['pair']) is not str or re.fullmatch(r'[A-Z0-9]{3,24}', payload['pair']) is None
                    or str(uuid.UUID(payload['cl_ord_id'])) != payload['cl_ord_id']):
                return False
            number(payload['volume']); number(payload['price'])
            parse_deadline(payload['deadline'])
            return True
        return set(payload) == {'nonce', 'txid'} and order_id(payload['txid'])
    except Exception:
        return False


def parse_deadline(value):
    if type(value) is not str or re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value) is None:
        raise ValueError()
    return int(datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp())


def candidate_execution_routes(*, peer_ip, certificate_sha256, policy_digest):
    return {ROUTES[action]: HttpsRoute(origin=ORIGIN, peer_ip=peer_ip,
        certificate_sha256=certificate_sha256, policy_digest=policy_digest,
        operations=frozenset({('POST', path)}), classifications=frozenset({'private-user'}),
        credential_headers=frozenset({'api-key', 'api-sign'}), request_encoding='form', response_limit=32768)
        for action, path in PATHS.items()}


class KrakenExecutionCredentials(permissions.KrakenPermissionCredentials):
    def headers_for(self, request, *, authorize):
        try:
            request = deepcopy(request)
            def current():
                if (authorize() is not True or self.registry.is_current(deepcopy(request)) is not True
                        or authorize() is not True):
                    raise ValueError()
            current()
            binding = deepcopy(self.registry.binding_for_egress(deepcopy(request)))
            current()
            if (type(binding) is not dict or set(binding) != {'credential_scope', 'payload'}
                    or not execution_request(request, binding['payload'])
                    or binding['credential_scope'].purpose != 'connection'):
                raise ValueError()
            credential = self.records.read(binding['credential_scope'])
            current()
            if (type(credential) is not dict or set(credential) != {'protocol', 'api_key', 'api_secret_b64'}
                    or credential['protocol'] != 'imortal-kraken-api-credential-v1'
                    or type(credential['api_key']) is not str
                    or re.fullmatch(r'[A-Za-z0-9+/=_-]{1,256}', credential['api_key']) is None
                    or type(credential['api_secret_b64']) is not str or len(credential['api_secret_b64']) > 512):
                raise ValueError()
            secret = base64.b64decode(credential['api_secret_b64'], validate=True)
            if not 32 <= len(secret) <= 256: raise ValueError()
            payload = binding['payload']
            body = urlencode(sorted(payload.items()), quote_via=quote)
            message = request['path'].encode('ascii') + hashlib.sha256((payload['nonce'] + body).encode('ascii')).digest()
            signature = base64.b64encode(hmac.new(secret, message, hashlib.sha512).digest()).decode('ascii')
            current()
            return {'api-key': credential['api_key'], 'api-sign': signature}
        except Exception:
            raise CustodyDenied('KRAKEN_EXECUTION_CREDENTIAL_RELEASE_DENIED') from None


class KrakenExecutionHandler:
    def __init__(self, *, registry, clock):
        if (not callable(clock) or any(not callable(getattr(registry, name, None)) for name in
                ('prepare_permission_egress', 'prepare_execution_egress', 'execution_policy', 'execution_is_current', 'execution_policy_is_current'))):
            raise CustodyDenied('KRAKEN_EXECUTION_POLICY_REQUIRED')
        self.registry, self.clock = registry, clock

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = deepcopy((request, intent))
            action = request['action']
            if request['venue_id'] != 'kraken' or action not in PATHS:
                raise ValueError()
            last = -1
            def current():
                nonlocal last
                now = self.clock()
                if (type(now) is not int or now < last or now < 0 or now >= intent['expires_at']
                        or authorize() is not True
                        or self.registry.execution_is_current(deepcopy(request), deepcopy(intent), now) is not True
                        or authorize() is not True):
                    raise ValueError()
                last = now
                return now
            current()
            policy = deepcopy(self.registry.execution_policy(deepcopy(request), deepcopy(intent)))
            parameters = intent['parameters']
            if action == 'exchange.order':
                if set(parameters) != {'pair', 'side', 'volume', 'limit_price', 'client_order_id', 'deadline'}:
                    raise ValueError()
                fields = {'pair', 'quantity_step', 'price_step', 'min_volume', 'min_notional',
                          'max_volume', 'max_notional', 'min_price', 'max_price', 'expires_at'}
                if type(policy) is not dict or set(policy) != fields or policy['pair'] != parameters['pair']:
                    raise ValueError()
                with localcontext() as ctx:
                    ctx.prec = 100
                    volume, price = number(parameters['volume']), number(parameters['limit_price'])
                    if (volume % number(policy['quantity_step']) or price % number(policy['price_step'])
                            or not number(policy['min_volume']) <= volume <= number(policy['max_volume'])
                            or not number(policy['min_price']) <= price <= number(policy['max_price'])
                            or not number(policy['min_notional']) <= volume * price <= number(policy['max_notional'])):
                        raise ValueError()
                expected = {'pair': parameters['pair'], 'type': parameters['side'], 'ordertype': 'limit',
                            'volume': parameters['volume'], 'price': parameters['limit_price'],
                            'cl_ord_id': parameters['client_order_id'], 'timeinforce': 'IOC', 'deadline': parameters['deadline']}
                deadline = parse_deadline(parameters['deadline'])
            else:
                if (set(parameters) != {'order_id'} or not order_id(parameters['order_id'])
                        or type(policy) is not dict or set(policy) != {'order_id', 'symbol', 'expires_at'}
                        or policy['order_id'] != parameters['order_id']
                        or type(policy['symbol']) is not str
                        or re.fullmatch(r'[A-Z0-9]{2,16}/[A-Z0-9]{2,16}', policy['symbol']) is None):
                    raise ValueError()
                expected = {'txid': parameters['order_id']}
            def active():
                now = current()
                if (type(policy['expires_at']) is not int or now >= policy['expires_at']
                        or self.registry.execution_policy_is_current(deepcopy(request), deepcopy(intent), deepcopy(policy), now) is not True):
                    raise ValueError()
                if action == 'exchange.order' and (not 2 <= deadline - now <= 60 or deadline > min(intent['expires_at'], policy['expires_at'])):
                    raise ValueError()
                return True
            active()
            # Re-query actual enrolled key permissions for this request/account.
            bundle = deepcopy(self.registry.prepare_permission_egress(deepcopy(request), deepcopy(intent)))
            if (type(bundle) is not dict or set(bundle) != BUNDLE
                    or not permissions.permission_request(bundle['request'], bundle['payload'])
                    or bundle['request'].get('subject_digest') != request['subject_digest']):
                raise ValueError()
            if not active(): raise ValueError()
            response = egress.execute(**bundle, parent_authorize=active)
            if not active() or not permissions.trade_only(response): raise ValueError()
            if action == 'exchange.status' and not {'query-open-trades', 'query-closed-trades'} <= set(response['result']['permissions']):
                raise ValueError()
            bundle = deepcopy(self.registry.prepare_execution_egress(deepcopy(request), deepcopy(intent)))
            if (type(bundle) is not dict or set(bundle) != BUNDLE
                    or not execution_request(bundle['request'], bundle['payload'])
                    or bundle['request'].get('route') != ROUTES[action]
                    or bundle['request'].get('subject_digest') != request['subject_digest']
                    or {k:v for k,v in bundle['payload'].items() if k != 'nonce'} != expected):
                raise ValueError()
            active()
            result = egress.execute(**bundle, parent_authorize=active)
            active()
            if type(result) is not dict or result.get('error') != [] or type(result.get('result')) is not dict:
                raise ValueError()
            value = result['result']
            if action == 'exchange.order':
                if type(value.get('txid')) is not list or len(value['txid']) != 1 or not order_id(value['txid'][0]): raise ValueError()
                return {'id': value['txid'][0]}
            if action == 'exchange.cancel':
                if type(value.get('count')) is not int or value['count'] != 1: raise ValueError()
                return {'id': parameters['order_id']}
            if set(value) != {parameters['order_id']}: raise ValueError()
            order = value[parameters['order_id']]
            if type(order) is not dict or order.get('status') not in ('open', 'closed', 'canceled', 'expired'): raise ValueError()
            with localcontext() as ctx:
                ctx.prec = 100
                filled, total = number(order['vol_exec'], True), number(order['vol'], True)
                if filled > total: raise ValueError()
                # Public result protocol currently uses numeric amounts; reject overflow.
                return {'id': parameters['order_id'], 'symbol': policy['symbol'], 'status': order['status'],
                        'filled': float(filled), 'remaining': float(total - filled)}
        except Exception:
            raise CustodyDenied('KRAKEN_EXECUTION_UNCERTAIN_DO_NOT_RETRY') from None
