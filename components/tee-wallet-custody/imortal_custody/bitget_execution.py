"""Wire validation for the unselected Bitget classic spot IOC route."""
import re
from dataclasses import replace
from decimal import Decimal
from types import MappingProxyType

from .anchored_records import AnchoredPrivateRecordRepository
from .bitget_permission_evidence import (
    BitgetPermissionCredentials, CREDENTIAL_HEADERS, ORIGIN, RESPONSE_LIMIT,
    ROUTE as PERMISSION_ROUTE, snapshot_bitget_authentication_headers, snapshot_credential_pair,
)
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_inspection_json, snapshot_public_json
from .egress import ProtectedEgressBroker
from .exchange_outbound import ProtectedExchangeOutbound
from .https_egress import HttpsRoute, protected_egress_broker
from .private_records import snapshot_record_scope
from .treasury_jit import require_accepted_treasury_jit_signing

ORDER_ROUTE = 'bitget-classic-spot-order'
ORDER_PATH = '/api/v2/spot/trade/place-order'
CANCEL_ROUTE = 'bitget-classic-spot-cancel'
CANCEL_PATH = '/api/v2/spot/trade/cancel-order'
STATUS_ROUTE = 'bitget-classic-spot-status'
STATUS_PATH = '/api/v2/spot/trade/orderInfo'
ORDER_FIELDS = frozenset({
    'symbol', 'side', 'orderType', 'force', 'size', 'price', 'clientOid',
    'requestTime', 'receiveWindow',
})
_DECIMAL = re.compile(r'(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?')
_ORDER_ID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
_PROVIDER_ORDER_ID = re.compile(r'[1-9][0-9]{0,31}')
_ACCOUNT_UID = re.compile(r'[1-9][0-9]{0,31}')
_SYMBOL = re.compile(r'[A-Z0-9]{3,24}')
_STATUS = MappingProxyType({
    'live': 'open', 'partially_filled': 'open', 'filled': 'closed', 'cancelled': 'canceled',
})


def _matches_market(market, owned_symbol):
    return (type(market) is str and re.fullmatch(r'[A-Z0-9]{1,16}/[A-Z0-9]{1,16}', market) is not None
            and type(owned_symbol) is str and market.replace('/', '') == owned_symbol)


def public_execution_result(action, result, *, market=None, owned_symbol=None):
    """Map a verified Bitget result to the common application response."""
    try:
        result = snapshot_public_json(result)
        if type(result) is not dict:
            raise ValueError()
        order_id = result.get('orderId')
        if type(order_id) is not str or _PROVIDER_ORDER_ID.fullmatch(order_id) is None:
            raise ValueError()
        if action in ('exchange.order', 'exchange.cancel') and set(result) == {'orderId', 'clientOid'}:
            return {'id': order_id}
        status = result.get('status')
        if (action != 'exchange.status'
                or set(result) != {'orderId', 'clientOid', 'status', 'size', 'baseVolume'}
                or not _matches_market(market, owned_symbol)
                or type(status) is not str or status not in _STATUS
                or not _valid_recorded_fill(status, result['baseVolume'], result['size'])):
            raise ValueError()
        filled = Decimal(result['baseVolume'])
        remaining = Decimal(result['size']) - filled
        return {'id': order_id, 'symbol': market, 'status': _STATUS[status],
                'filled': float(filled), 'remaining': float(remaining)}
    except (ValueError, RuntimeError, KeyError, TypeError):
        raise CustodyDenied('BITGET_PUBLIC_EXECUTION_RESULT_REQUIRED') from None


def candidate_execution_routes(*, peer_ip, certificate_sha256, policy_digest):
    profiles = (
        (ORDER_ROUTE, 'POST', ORDER_PATH, frozenset()),
        (CANCEL_ROUTE, 'POST', CANCEL_PATH, frozenset()),
        (STATUS_ROUTE, 'GET', STATUS_PATH, frozenset({'orderId', 'clientOid'})),
    )
    return MappingProxyType({
        name: HttpsRoute(
            origin=ORIGIN, peer_ip=peer_ip, certificate_sha256=certificate_sha256,
            policy_digest=policy_digest, operations=frozenset({(method, path)}),
            classifications=frozenset({'private-user'}), credential_headers=CREDENTIAL_HEADERS,
            query_fields=query_fields, response_limit=RESPONSE_LIMIT,
        )
        for name, method, path, query_fields in profiles
    })


def _positive_decimal(value):
    return (type(value) is str and _DECIMAL.fullmatch(value) is not None
            and any(char in '123456789' for char in value))


def order_request(request, payload, *, now_ms):
    """Validate the wire shape and freshness before independent policy evaluation."""
    try:
        request, payload = snapshot_public_json([request, payload])
        if (type(request) is not dict or type(payload) is not dict
                or set(payload) != ORDER_FIELDS
                or request.get('protocol') != 'imortal-egress-request-v1'
                or request.get('route') != ORDER_ROUTE or request.get('origin') != ORIGIN
                or request.get('method') != 'POST' or request.get('path') != ORDER_PATH
                or request.get('classification') != 'private-user'
                or request.get('payload_digest') != digest(payload)):
            return False
        if (any(type(value) is not str for value in payload.values())
                or payload['orderType'] != 'limit' or payload['force'] != 'ioc'
                or payload['side'] not in ('buy', 'sell')
                or _SYMBOL.fullmatch(payload['symbol']) is None
                or _ORDER_ID.fullmatch(payload['clientOid']) is None
                or not _positive_decimal(payload['price'])
                or not _positive_decimal(payload['size'])
                or payload['receiveWindow'] != '5000'
                or re.fullmatch(r'[1-9][0-9]{0,15}', payload['requestTime']) is None
                or type(now_ms) is not int):
            return False
        return 0 <= now_ms - int(payload['requestTime']) < 5000
    except (ValueError, RuntimeError):
        return False


def cancel_request(request, payload, *, owned_symbol, owned_order_id):
    """Verify the wire request against the independently resolved order record."""
    if (type(owned_symbol) is not str or _SYMBOL.fullmatch(owned_symbol) is None
            or type(owned_order_id) is not str or _PROVIDER_ORDER_ID.fullmatch(owned_order_id) is None):
        return False
    try:
        request, payload = snapshot_public_json([request, payload])
        return (type(request) is dict
                and request.get('protocol') == 'imortal-egress-request-v1'
                and request.get('route') == CANCEL_ROUTE and request.get('origin') == ORIGIN
                and request.get('method') == 'POST' and request.get('path') == CANCEL_PATH
                and request.get('classification') == 'private-user'
                and payload == {'symbol': owned_symbol, 'orderId': owned_order_id, 'tpslType': 'normal'}
                and request.get('payload_digest') == digest(payload))
    except (ValueError, RuntimeError):
        return False


def project_order_acknowledgement(response, *, expected_client_oid):
    """Return only the identifiers from a matching provider acknowledgement."""
    try:
        if type(expected_client_oid) is not str or _ORDER_ID.fullmatch(expected_client_oid) is None:
            raise ValueError()
        response = snapshot_inspection_json(response)
        if type(response) is not dict or response.get('code') != '00000':
            raise ValueError()
        data = response.get('data')
        if type(data) is not dict or data.get('clientOid') != expected_client_oid:
            raise ValueError()
        order_id = data.get('orderId')
        if type(order_id) is not str or _PROVIDER_ORDER_ID.fullmatch(order_id) is None:
            raise ValueError()
        return {'orderId': order_id, 'clientOid': expected_client_oid}
    except (ValueError, RuntimeError):
        raise CustodyDenied('BITGET_ORDER_ACKNOWLEDGEMENT_UNCERTAIN_DO_NOT_RETRY') from None


def bind_order_response_validator(request, payload, *, now_ms):
    """Create a protected HTTPS response validator for one exact submission."""
    try:
        request, payload = snapshot_public_json([request, payload])
        if not order_request(request, payload, now_ms=now_ms):
            raise ValueError()
        for name in ('subject_digest', 'policy_digest'):
            if type(request.get(name)) is not str:
                raise ValueError()
            hex_digest(request[name])
        client_oid = payload['clientOid']
    except (ValueError, RuntimeError):
        raise CustodyDenied('BITGET_ORDER_RESPONSE_BINDING_REQUIRED') from None

    def validate(actual_request, response):
        try:
            if snapshot_public_json(actual_request) != request:
                raise ValueError()
        except (ValueError, RuntimeError):
            raise CustodyDenied('BITGET_ORDER_RESPONSE_BINDING_REQUIRED') from None
        return project_order_acknowledgement(response, expected_client_oid=client_oid)

    return validate


def project_cancel_acknowledgement(response, *, owned_order_id, owned_client_oid):
    """Match both identifiers without treating an acknowledgement as final status."""
    try:
        projected = project_order_acknowledgement(response, expected_client_oid=owned_client_oid)
        if type(owned_order_id) is not str or projected['orderId'] != owned_order_id:
            raise ValueError()
        return projected
    except (ValueError, RuntimeError):
        raise CustodyDenied('BITGET_CANCEL_ACKNOWLEDGEMENT_UNCERTAIN_DO_NOT_RETRY') from None


def _require_recorded_cancel_request(request, payload, record):
    order = _recorded_order_payload(record)
    subject = record['request'].get('subject_digest')
    if (type(subject) is not str or not hex_digest(subject)
            or record['status'] not in (None, 'live', 'partially_filled')
            or not _valid_recorded_fill(record['status'], record['base_volume'], order['size'])
            or not cancel_request(request, payload, owned_symbol=order['symbol'],
                                  owned_order_id=record['provider_order_id'])
            or request.get('subject_digest') != subject):
        raise ValueError()


def _valid_recorded_fill(status, fill, size):
    if type(fill) is not str or _DECIMAL.fullmatch(fill) is None or not _positive_decimal(size):
        return False
    executed, amount = Decimal(fill), Decimal(size)
    if status in (None, 'live'):
        return executed == 0
    if status == 'partially_filled':
        return 0 < executed < amount
    if status == 'filled':
        return executed == amount
    return status == 'cancelled' and executed < amount


def bind_cancel_response_validator(request, payload, *, record):
    """Bind a cancellation acknowledgement to the exact owned-order request."""
    try:
        request, payload, record = snapshot_public_json([request, payload, record])
        _require_recorded_cancel_request(request, payload, record)
        if type(request.get('policy_digest')) is not str:
            raise ValueError()
        hex_digest(request['policy_digest'])
    except Exception:
        raise CustodyDenied('BITGET_CANCEL_RESPONSE_BINDING_REQUIRED') from None

    def validate(actual_request, response):
        try:
            if snapshot_public_json(actual_request) != request:
                raise ValueError()
        except (ValueError, RuntimeError):
            raise CustodyDenied('BITGET_CANCEL_RESPONSE_BINDING_REQUIRED') from None
        return project_cancel_acknowledgement(
            response, owned_order_id=record['provider_order_id'],
            owned_client_oid=record['payload']['clientOid'],
        )

    return validate


def status_request(request, payload, *, owned_order_id, owned_client_oid=None):
    try:
        if owned_order_id is None:
            if type(owned_client_oid) is not str or _ORDER_ID.fullmatch(owned_client_oid) is None:
                return False
            expected = {'clientOid': owned_client_oid}
        else:
            if type(owned_order_id) is not str or _PROVIDER_ORDER_ID.fullmatch(owned_order_id) is None:
                return False
            expected = {'orderId': owned_order_id}
        request, payload = snapshot_public_json([request, payload])
        return (type(request) is dict
                and request.get('protocol') == 'imortal-egress-request-v1'
                and request.get('route') == STATUS_ROUTE and request.get('origin') == ORIGIN
                and request.get('method') == 'GET' and request.get('path') == STATUS_PATH
                and request.get('classification') == 'private-user'
                and payload == expected
                and request.get('payload_digest') == digest(payload))
    except (ValueError, RuntimeError):
        return False


def execution_authentication_input(request, payload, *, timestamp_ms, now_ms,
                                   owned_order_id=None, owned_symbol=None, owned_client_oid=None):
    """Build the exact authentication bytes for an already authorized operation."""
    try:
        request, payload = snapshot_public_json([request, payload])
        if (type(request) is not dict or type(timestamp_ms) is not int or type(now_ms) is not int
                or not 0 < timestamp_ms <= now_ms < 10**16 or now_ms - timestamp_ms >= 5000):
            raise ValueError()
        route = request.get('route')
        if route == ORDER_ROUTE:
            if not order_request(request, payload, now_ms=now_ms):
                raise ValueError()
        elif route == CANCEL_ROUTE:
            if not cancel_request(request, payload, owned_symbol=owned_symbol, owned_order_id=owned_order_id):
                raise ValueError()
        elif route == STATUS_ROUTE:
            if not status_request(request, payload, owned_order_id=owned_order_id,
                                  owned_client_oid=owned_client_oid):
                raise ValueError()
            field, value = next(iter(payload.items()))
            return f'{timestamp_ms}GET{STATUS_PATH}?{field}={value}'.encode('ascii')
        else:
            raise ValueError()
        return f"{timestamp_ms}POST{request['path']}".encode('ascii') + canonical(payload)
    except (ValueError, RuntimeError):
        raise CustodyDenied('BITGET_EXECUTION_AUTHENTICATION_INPUT_REQUIRED') from None


class BitgetExecutionCredentials:
    """Delegate an exact execution request to the protected trading signer."""

    def __init__(self, *, trading_scope, main_scope, subject_digest, binding_for_egress,
                 clock_ms, sign_headers):
        if (type(subject_digest) is not str
                or not all(callable(port) for port in (binding_for_egress, clock_ms, sign_headers))):
            raise CustodyDenied('BITGET_EXECUTION_CREDENTIAL_BINDING_REQUIRED')
        try:
            self._credential_scopes = snapshot_credential_pair(main_scope, trading_scope)
        except CustodyDenied:
            raise CustodyDenied('BITGET_EXECUTION_CREDENTIAL_BINDING_REQUIRED') from None
        self._scope = self._credential_scopes[1]
        self._subject = hex_digest(subject_digest)
        self._binding = binding_for_egress
        self._clock_ms = clock_ms
        self._sign_headers = sign_headers

    def headers_for(self, request, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request = snapshot_public_json(request)
            if (type(request) is not dict or request.get('subject_digest') != self._subject
                    or request.get('route') not in (ORDER_ROUTE, CANCEL_ROUTE, STATUS_ROUTE)
                    or authorize() is not True):
                raise ValueError()
            binding = snapshot_public_json(self._binding(snapshot_public_json(request)))
            if (type(binding) is not dict or set(binding) !=
                    {'payload', 'timestamp_ms', 'owned_order_id', 'owned_symbol', 'owned_client_oid'}):
                raise ValueError()
            last = self._clock_ms()
            message = execution_authentication_input(request, now_ms=last, **binding)

            def current():
                nonlocal last
                if authorize() is not True:
                    return False
                now = self._clock_ms()
                if type(now) is not int or now < last:
                    return False
                if execution_authentication_input(request, now_ms=now, **binding) != message:
                    return False
                last = now
                return True

            if not current():
                raise ValueError()
            headers = snapshot_bitget_authentication_headers(
                self._sign_headers(self._scope, message, authorize=current),
                timestamp_ms=binding['timestamp_ms'],
            )
            if not current():
                raise ValueError()
            return headers
        except Exception:
            raise CustodyDenied('BITGET_EXECUTION_CREDENTIAL_BINDING_REQUIRED') from None


class BitgetCredentialRouter:
    """Fixed routing for the candidate HTTPS transport."""

    def __init__(self, *, permission, execution):
        if (type(permission) is not BitgetPermissionCredentials
                or type(execution) is not BitgetExecutionCredentials
                or permission._subject_digest != execution._subject
                or permission._credential_scopes != execution._credential_scopes):
            raise CustodyDenied('BITGET_CREDENTIAL_ROUTER_REQUIRED')
        self._routes = MappingProxyType({
            PERMISSION_ROUTE: permission,
            ORDER_ROUTE: execution, CANCEL_ROUTE: execution, STATUS_ROUTE: execution,
        })
        self._subaccount_uid = permission._subaccount_uid

    def headers_for(self, request, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request = snapshot_public_json(request)
            if type(request) is not dict or type(request.get('route')) is not str:
                raise ValueError()
            handler = self._routes[request['route']]
        except (ValueError, RuntimeError, KeyError):
            raise CustodyDenied('BITGET_CREDENTIAL_ROUTING_DENIED') from None
        return handler.headers_for(request, authorize=authorize)


def project_order_status(response, *, owned_order_id, owned_client_oid, owned_symbol,
                         owned_side, owned_size, owned_price, previous_status=None,
                         previous_base_volume='0'):
    """Match one owned order and return only fields used for reconciliation."""
    try:
        if (owned_order_id is not None and
                (type(owned_order_id) is not str or _PROVIDER_ORDER_ID.fullmatch(owned_order_id) is None)
                or type(owned_client_oid) is not str or _ORDER_ID.fullmatch(owned_client_oid) is None
                or type(owned_symbol) is not str or _SYMBOL.fullmatch(owned_symbol) is None
                or type(owned_side) is not str or owned_side not in ('buy', 'sell')
                or not _positive_decimal(owned_size) or not _positive_decimal(owned_price)
                or (previous_status is not None and
                    (type(previous_status) is not str or previous_status not in
                     ('live', 'partially_filled', 'filled', 'cancelled')))
                or not _valid_recorded_fill(previous_status, previous_base_volume, owned_size)):
            raise ValueError()
        response = snapshot_inspection_json(response)
        if type(response) is not dict or response.get('code') != '00000':
            raise ValueError()
        orders = response.get('data')
        if type(orders) is not list or len(orders) != 1 or type(orders[0]) is not dict:
            raise ValueError()
        order = orders[0]
        provider_order_id = order.get('orderId')
        status, size, filled = order.get('status'), order.get('size'), order.get('baseVolume')
        price = order.get('price')
        if (type(provider_order_id) is not str or _PROVIDER_ORDER_ID.fullmatch(provider_order_id) is None
                or owned_order_id is not None and provider_order_id != owned_order_id
                or order.get('clientOid') != owned_client_oid
                or order.get('symbol') not in (owned_symbol, owned_symbol.lower())
                or order.get('orderType') != 'limit' or order.get('side') != owned_side
                or status not in ('live', 'partially_filled', 'filled', 'cancelled')
                or not _positive_decimal(price) or not _valid_recorded_fill(status, filled, size)):
            raise ValueError()
        amount, executed = Decimal(size), Decimal(filled)
        previous_executed = Decimal(previous_base_volume)
        if (amount != Decimal(owned_size) or Decimal(price) != Decimal(owned_price)
                or executed < previous_executed
                or previous_status in ('filled', 'cancelled')
                and (status != previous_status or executed != previous_executed)):
            raise ValueError()
        return {'orderId': provider_order_id, 'clientOid': owned_client_oid,
                'status': status, 'size': size, 'baseVolume': filled}
    except (ValueError, RuntimeError):
        raise CustodyDenied('BITGET_ORDER_STATUS_UNCERTAIN') from None


def _recorded_order_payload(record):
    if (type(record) is not dict
            or set(record) != {'request', 'payload', 'market', 'provider_order_id', 'status', 'base_volume'}):
        raise ValueError()
    payload = record['payload']
    request_time = payload.get('requestTime') if type(payload) is dict else None
    if (type(request_time) is not str or re.fullmatch(r'[1-9][0-9]{0,15}', request_time) is None
            or not order_request(record['request'], payload, now_ms=int(request_time))
            or not _matches_market(record['market'], payload['symbol'])):
        raise ValueError()
    return payload


def reconcile_recorded_order(response, *, record):
    """Validate a status reply against an authoritative order journal snapshot.

    The journal owner must compare and commit against that same snapshot.
    """
    try:
        record = snapshot_public_json(record)
        payload = _recorded_order_payload(record)
        return project_order_status(
            response, owned_order_id=record['provider_order_id'], owned_client_oid=payload['clientOid'],
            owned_symbol=payload['symbol'], owned_side=payload['side'], owned_size=payload['size'],
            owned_price=payload['price'], previous_status=record['status'],
            previous_base_volume=record['base_volume'],
        )
    except (ValueError, RuntimeError):
        raise CustodyDenied('BITGET_ORDER_STATUS_UNCERTAIN') from None


def _require_order_reservation(records, scope, request):
    if (type(records) is not AnchoredPrivateRecordRepository
            or scope.purpose != 'transaction' or scope.revision != 1
            or type(request) is not dict or type(request.get('subject_digest')) is not str
            or re.fullmatch(r'[0-9a-f]{64}', request['subject_digest']) is None):
        raise ValueError()


def _pending_order_record(request, payload, market):
    return {'request': request, 'payload': payload, 'market': market, 'provider_order_id': None,
            'status': None, 'base_volume': '0'}


def _reservation_is_current(records, scope, request, payload, *, market, authorize):
    return (authorize() is True
            and snapshot_public_json(records.read(scope)) == _pending_order_record(request, payload, market)
            and authorize() is True)


def reserve_order_record(records, scope, request, payload, *, market, clock_ms, authorize):
    """Persist the exact order before dispatch. This record grants no send authority."""
    try:
        scope = snapshot_record_scope(scope)
        request, payload = snapshot_public_json([request, payload])
        _require_order_reservation(records, scope, request)
        if type(payload) is not dict or not _matches_market(market, payload.get('symbol')):
            raise ValueError()
        last = -1

        def current():
            nonlocal last
            if authorize() is not True:
                raise ValueError()
            now = clock_ms()
            if type(now) is not int or now < last or not order_request(request, payload, now_ms=now):
                raise ValueError()
            last = now

        current()
        record = _pending_order_record(request, payload, market)
        current()
        receipt = snapshot_public_json(records.save(scope, record, previous_revision=0))
        if receipt != {'record_ref': scope.record_ref, 'revision': 1}:
            raise ValueError()
        current()
        if snapshot_public_json(records.read(scope)) != record:
            raise ValueError()
        current()
        return scope
    except Exception:
        raise CustodyDenied('BITGET_ORDER_RESERVATION_UNCERTAIN_DO_NOT_SEND') from None


def submit_recorded_order(*, outbound, egress, records, scope, credential_ref,
                          request, payload, market, prepare_egress, clock_ms, authorize):
    """Candidate sender. The measured factory owns the bindings and authorization."""
    require_accepted_treasury_jit_signing()
    try:
        request, payload = snapshot_public_json([request, payload])
        scope = snapshot_record_scope(scope)
        _require_order_reservation(records, scope, request)
        if (type(outbound) is not ProtectedExchangeOutbound or type(egress) is not ProtectedEgressBroker
                or type(credential_ref) is not str or type(payload) is not dict
                or not _matches_market(market, payload.get('symbol'))):
            raise ValueError()
        credential_ref = hex_digest(credential_ref)
        last = -1

        def checked_clock():
            nonlocal last
            now = clock_ms()
            if type(now) is not int or now < last or not order_request(request, payload, now_ms=now):
                raise ValueError()
            last = now
            return now

        def current():
            if authorize() is not True:
                return False
            checked_clock()
            return True

        def prepare(*, authorize):
            reserve_order_record(records, scope, request, payload, market=market,
                                 clock_ms=checked_clock, authorize=authorize)
            bundle = snapshot_public_json(prepare_egress(
                snapshot_public_json(request), snapshot_public_json(payload), authorize=authorize,
            ))
            if (type(bundle) is not dict
                    or set(bundle) != {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}
                    or bundle['request'] != request or bundle['payload'] != payload):
                raise ValueError()
            return bundle

        def send(bundle, *, authorize):
            def reservation_current():
                return _reservation_is_current(records, scope, request, payload,
                                               market=market, authorize=authorize)

            if not reservation_current():
                raise ValueError()
            acknowledgement = egress.execute(**bundle, parent_authorize=reservation_current)
            if not reservation_current():
                raise ValueError()
            return commit_order_acknowledgement(records, scope, request=request, payload=payload,
                                                market=market, acknowledgement=acknowledgement,
                                                authorize=authorize)

        result = outbound.run(credential_ref=credential_ref, request_digest=digest(request),
                              prepare=prepare, send=send, authorize=current)
        return public_execution_result('exchange.order', result)
    except Exception:
        raise CustodyDenied('BITGET_ORDER_SUBMISSION_UNCERTAIN_DO_NOT_RETRY') from None


def recover_recorded_order(*, egress, records, scope, request, payload, market, prepare_egress, authorize):
    """Read one owned order via an independently authorized recovery request."""
    require_accepted_treasury_jit_signing()
    try:
        scope = snapshot_record_scope(scope)
        request, payload = snapshot_public_json([request, payload])
        if (type(egress) is not ProtectedEgressBroker
                or type(records) is not AnchoredPrivateRecordRepository
                or scope.purpose != 'transaction' or authorize() is not True):
            raise ValueError()
        record = snapshot_public_json(records.read(scope))
        _require_recorded_status_request(request, payload, record)
        symbol = record['payload']['symbol']
        if type(market) is not str or market != record['market']:
            raise ValueError()

        def current():
            return (authorize() is True
                    and snapshot_public_json(records.read(scope)) == record
                    and authorize() is True)

        if not current():
            raise ValueError()
        bundle = snapshot_public_json(prepare_egress(
            snapshot_public_json(request), snapshot_public_json(payload), authorize=current,
        ))
        if (type(bundle) is not dict
                or set(bundle) != {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}
                or bundle['request'] != request or bundle['payload'] != payload or not current()):
            raise ValueError()
        response = egress.execute(**bundle, parent_authorize=current)
        if not current():
            raise ValueError()
        # The commit performs its own revision CAS and checks authority around
        # readback, after the old revision has ceased to be current.
        result = commit_order_reconciliation(records, scope, response, request=request,
                                             payload=payload, authorize=authorize)
        return public_execution_result('exchange.status', result, market=record['market'], owned_symbol=symbol)
    except Exception:
        raise CustodyDenied('BITGET_ORDER_RECOVERY_UNCERTAIN_DO_NOT_RETRY') from None


def cancel_recorded_order(*, outbound, egress, records, scope, credential_ref,
                          request, payload, prepare_egress, authorize):
    """Submit a cancellation for an exact current order through the send lane."""
    require_accepted_treasury_jit_signing()
    try:
        scope = snapshot_record_scope(scope)
        request, payload = snapshot_public_json([request, payload])
        if (type(outbound) is not ProtectedExchangeOutbound or type(egress) is not ProtectedEgressBroker
                or type(records) is not AnchoredPrivateRecordRepository or scope.purpose != 'transaction'
                or type(credential_ref) is not str or authorize() is not True):
            raise ValueError()
        record = snapshot_public_json(records.read(scope))
        _require_recorded_cancel_request(request, payload, record)
        order = record['payload']

        def current():
            return (authorize() is True and snapshot_public_json(records.read(scope)) == record
                    and authorize() is True)

        def prepare(*, authorize):
            bundle = snapshot_public_json(prepare_egress(
                snapshot_public_json(request), snapshot_public_json(payload), authorize=authorize,
            ))
            if (type(bundle) is not dict
                    or set(bundle) != {'request', 'payload', 'challenge', 'root_receipt', 'disclosure_receipt'}
                    or bundle['request'] != request or bundle['payload'] != payload):
                raise ValueError()
            return bundle

        def send(bundle, *, authorize):
            acknowledgement = snapshot_public_json(egress.execute(**bundle, parent_authorize=authorize))
            if acknowledgement != {'orderId': record['provider_order_id'], 'clientOid': order['clientOid']}:
                raise ValueError()
            return acknowledgement

        result = outbound.run(credential_ref=hex_digest(credential_ref), request_digest=digest(request),
                              prepare=prepare, send=send, authorize=current)
        return public_execution_result('exchange.cancel', result)
    except Exception:
        raise CustodyDenied('BITGET_CANCEL_SUBMISSION_UNCERTAIN_DO_NOT_RETRY') from None


def commit_order_reconciliation(records, scope, response, *, request, payload, authorize):
    """Advance only the anchored order revision used to validate the reply."""
    try:
        scope = snapshot_record_scope(scope)
        request, payload = snapshot_public_json([request, payload])
        response = snapshot_inspection_json(response)
        if (type(records) is not AnchoredPrivateRecordRepository
                or scope.purpose != 'transaction' or authorize() is not True):
            raise ValueError()
        previous = snapshot_public_json(records.read(scope))
        _require_recorded_status_request(request, payload, previous)
        result = reconcile_recorded_order(response, record=previous)
        updated = {**previous, 'provider_order_id': result['orderId'],
                   'status': result['status'], 'base_volume': result['baseVolume']}
        _commit_record_revision(records, scope, updated, authorize)
        return result
    except Exception:
        raise CustodyDenied('BITGET_RECONCILIATION_COMMIT_UNCERTAIN_DO_NOT_RETRY') from None


def _require_recorded_status_request(request, payload, record):
    order = _recorded_order_payload(record)
    subject = record['request'].get('subject_digest')
    if (type(subject) is not str or re.fullmatch(r'[0-9a-f]{64}', subject) is None
            or not _valid_recorded_fill(record['status'], record['base_volume'], order['size'])
            or not status_request(
                request, payload, owned_order_id=record['provider_order_id'],
                owned_client_oid=order['clientOid'],
            )
            or request.get('subject_digest') != subject):
        raise ValueError()


def bind_status_response_validator(request, payload, *, record, expected_account_uid):
    """Bind a raw HTTPS reply to the enrolled account and exact order revision."""
    try:
        request, payload, record = snapshot_public_json([request, payload, record])
        _require_recorded_status_request(request, payload, record)
        if (type(request.get('policy_digest')) is not str
                or type(expected_account_uid) is not str
                or _ACCOUNT_UID.fullmatch(expected_account_uid) is None):
            raise ValueError()
        hex_digest(request['policy_digest'])
    except Exception:
        raise CustodyDenied('BITGET_ORDER_STATUS_BINDING_REQUIRED') from None

    def validate(actual_request, response):
        try:
            if snapshot_public_json(actual_request) != request:
                raise ValueError()
            response = snapshot_inspection_json(response)
            rows = response.get('data') if type(response) is dict else None
            if (type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict
                    or rows[0].get('userId') != expected_account_uid):
                raise ValueError()
        except (ValueError, RuntimeError):
            raise CustodyDenied('BITGET_ORDER_STATUS_BINDING_REQUIRED') from None
        status = reconcile_recorded_order(response, record=record)
        order = record['payload']
        # Preserve the fields required for a second check against journal readback.
        return {'code': '00000', 'data': [{
            **status, 'symbol': order['symbol'], 'side': order['side'],
            'orderType': 'limit', 'price': order['price'],
        }]}

    return validate


class BitgetExecutionTransportBinding:
    """Select the transport components for one candidate execution request."""

    def __init__(self, *, credentials, request, payload, pins, now_ms, record=None):
        try:
            request, payload, pins, record = snapshot_public_json([request, payload, pins, record])
            if (type(credentials) is not BitgetCredentialRouter or type(request) is not dict
                    or type(pins) is not dict
                    or set(pins) != {'peer_ip', 'certificate_sha256', 'policy_digest'}
                    or request.get('policy_digest') != pins['policy_digest']):
                raise ValueError()
            route_name = request.get('route')
            route = candidate_execution_routes(**pins)[route_name]
            if request.get('subject_digest') != credentials._routes[route_name]._subject:
                raise ValueError()
            if route_name == ORDER_ROUTE:
                validate = bind_order_response_validator(request, payload, now_ms=now_ms)
            elif route_name == CANCEL_ROUTE:
                validate = bind_cancel_response_validator(request, payload, record=record)
            else:
                validate = bind_status_response_validator(
                    request, payload, record=record,
                    expected_account_uid=credentials._subaccount_uid,
                )
            self.routes = MappingProxyType({route_name: route})
            self.credentials = credentials
            self._request, self._payload = request, payload
            self.validate_response = validate
        except Exception:
            raise CustodyDenied('BITGET_EXECUTION_TRANSPORT_BINDING_REQUIRED') from None

    def validate_request(self, request, payload):
        try:
            request, payload = snapshot_public_json([request, payload])
            return request == self._request and payload == self._payload
        except (ValueError, RuntimeError):
            return False

    def build_broker(self, *, authority, context, route_authority, disclosure, inspection):
        if any(port is None for port in (authority, disclosure, inspection)):
            raise CustodyDenied('BITGET_EXECUTION_TRANSPORT_BINDING_REQUIRED')
        return protected_egress_broker(
            authority=authority, routes=dict(self.routes), context=context,
            route_authority=route_authority, validate_request=self.validate_request,
            validate_response=self.validate_response, credentials=self.credentials,
            disclosure=disclosure, inspection=inspection,
        )


def commit_order_acknowledgement(records, scope, *, request, payload, market, acknowledgement, authorize):
    """Record a projected placement acknowledgement before releasing the send lane."""
    try:
        scope = snapshot_record_scope(scope)
        request, payload, acknowledgement = snapshot_public_json([request, payload, acknowledgement])
        if (type(records) is not AnchoredPrivateRecordRepository
                or scope.purpose != 'transaction' or scope.revision != 1
                or type(payload) is not dict or not _matches_market(market, payload.get('symbol'))
                or type(acknowledgement) is not dict
                or set(acknowledgement) != {'orderId', 'clientOid'}
                or authorize() is not True):
            raise ValueError()
        previous = snapshot_public_json(records.read(scope))
        if previous != _pending_order_record(request, payload, market):
            raise ValueError()
        projected = project_order_acknowledgement(
            {'code': '00000', 'data': acknowledgement}, expected_client_oid=payload['clientOid'],
        )
        _commit_record_revision(records, scope, {**previous, 'provider_order_id': projected['orderId']},
                                authorize)
        return projected
    except Exception:
        raise CustodyDenied('BITGET_ACKNOWLEDGEMENT_COMMIT_UNCERTAIN_DO_NOT_RETRY') from None


def _commit_record_revision(records, scope, updated, authorize):
    successor = replace(scope, revision=scope.revision + 1)
    successor.validate()
    if authorize() is not True:
        raise ValueError()
    receipt = snapshot_public_json(records.save(successor, updated, previous_revision=scope.revision))
    if (receipt != {'record_ref': scope.record_ref, 'revision': successor.revision}
            or authorize() is not True
            or snapshot_public_json(records.read(successor)) != updated
            or authorize() is not True):
        raise ValueError()
