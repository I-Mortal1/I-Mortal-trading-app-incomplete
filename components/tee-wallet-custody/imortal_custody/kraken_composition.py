"""Explicit protected Kraken assembly. Does not deploy or enable live trading.

Construct only inside the approved request-owned SNP factory with real durable
policy services. No environment credentials, arbitrary route or network fallback.
"""
from copy import deepcopy
from types import MappingProxyType
from .common import CustodyDenied, digest, hex_digest, snapshot_inspection_json, snapshot_public_json
from .exchange_outbound import ProtectedExchangeOutbound
from .anchored_records import AnchoredPrivateRecordRepository
from .permission_composition import READ_ACTIONS
from . import kraken_permissions as permission
from . import kraken_execution as execution


class _KrakenCredentials:
    def __init__(self, *, records, registry, actions):
        self._permission = permission.KrakenPermissionCredentials(records=records, registry=registry)
        self._execution = execution.KrakenExecutionCredentials(records=records, registry=registry)
        self._routes = frozenset(execution.ROUTES[action] for action in actions)

    def headers_for(self, request, *, authorize):
        try:
            request = snapshot_public_json(request)
            if type(request) is not dict or not callable(authorize): raise ValueError()
            if request.get('route') == permission.ROUTE:
                return self._permission.headers_for(request, authorize=authorize)
            if request.get('route') not in self._routes: raise ValueError()
            return self._execution.headers_for(request, authorize=authorize)
        except Exception:
            raise CustodyDenied('KRAKEN_SCOPED_CREDENTIALS_DENIED') from None


class _KrakenHandler:
    def __init__(self, *, registry, clock, actions, outbound):
        self._permission = permission.KrakenPermissionHandler(registry=registry)
        self._execution = execution.KrakenExecutionHandler(registry=registry, clock=clock)
        self._actions = READ_ACTIONS | actions
        self._outbound, self._registry = outbound, registry

    def execute(self, request, intent, *, egress, authorize):
        try:
            request, intent = snapshot_public_json([request, intent])
            if (type(request) is not dict or request.get('venue_id') != 'kraken'
                    or request.get('action') not in self._actions or authorize() is not True):
                raise ValueError()
            handler = self._permission if request['action'] in READ_ACTIONS else self._execution
            credential = hex_digest(self._registry.credential_ref_for_request(deepcopy(request), deepcopy(intent)))
            def prepare(*, authorize):
                if authorize() is not True: raise ValueError()
                return deepcopy((request, intent))
            def send(prepared, *, authorize):
                return handler.execute(*prepared, egress=egress, authorize=authorize)
            return self._outbound.run(credential_ref=credential, request_digest=digest(request),
                                      prepare=prepare, send=send, authorize=authorize)
        except Exception:
            raise CustodyDenied('KRAKEN_SCOPED_EXECUTION_UNCERTAIN_DO_NOT_RETRY') from None


class KrakenTradingComposition:
    def __init__(self, *, records, registry, route_pins, execution_actions, clock, outbound):
        try:
            route_pins = snapshot_public_json(route_pins)
            if (not isinstance(records, AnchoredPrivateRecordRepository)
                    or type(outbound) is not ProtectedExchangeOutbound
                    or type(execution_actions) is not frozenset or not execution_actions
                    or not execution_actions <= set(execution.PATHS) or not callable(clock)
                    or type(route_pins) is not dict
                    or set(route_pins) != {permission.ROUTE} | {execution.ROUTES[action] for action in execution_actions}
                    or any(not callable(getattr(registry, method, None)) for method in (
                        'binding_for_egress', 'is_current', 'prepare_permission_egress',
                        'permission_identity_for',
                        'prepare_execution_egress', 'execution_policy', 'execution_is_current',
                        'execution_policy_is_current', 'credential_ref_for_request'))):
                raise ValueError()
            actions = frozenset(execution_actions)
            routes = {}
            for route, pins in route_pins.items():
                if type(pins) is not dict or set(pins) != {'peer_ip', 'certificate_sha256', 'policy_digest'}:
                    raise ValueError()
                if route == permission.ROUTE:
                    routes[route] = permission.candidate_permission_route(**pins)
                else:
                    routes[route] = execution.candidate_execution_routes(**pins)[route]
            self.routes = MappingProxyType(routes)
            self._registry = registry
            self.credentials = _KrakenCredentials(records=records, registry=registry, actions=actions)
            self.handlers = MappingProxyType({'kraken': _KrakenHandler(registry=registry, clock=clock, actions=actions, outbound=outbound)})
            self.enabled_actions = MappingProxyType({'kraken': READ_ACTIONS | actions})
        except Exception:
            raise CustodyDenied('KRAKEN_EXPLICIT_COMPOSITION_REQUIRED') from None

    def validate_request(self, request, payload):
        try:
            request, payload = snapshot_public_json([request, payload])
            if type(request) is not dict or request.get('route') not in self.routes: return False
            if request['route'] == permission.ROUTE:
                return permission.permission_request(request, payload)
            return execution.execution_request(request, payload)
        except Exception:
            return False

    def validate_response(self, request, response):
        """Discard account identity/extra provider fields before broker return."""
        try:
            request, response = snapshot_inspection_json([request, response])
            if (type(request) is not dict or request.get('route') not in self.routes
                    or type(response) is not dict or response.get('error') != []
                    or type(response.get('result')) is not dict):
                raise ValueError()
            value, route = response['result'], request['route']
            if route == permission.ROUTE:
                permission.require_enrolled_key_info(
                    value, self._registry.permission_identity_for(deepcopy(request)),
                )
                p = value['permissions']
                if (type(p) is not list or len(p) > 64
                        or any(type(v) is not str or len(v) > 128 for v in p)):
                    raise ValueError()
                projected = {'permissions': p}
            elif route == execution.ROUTES['exchange.order']:
                if type(value.get('txid')) is not list or len(value['txid']) != 1 or not execution.order_id(value['txid'][0]):
                    raise ValueError()
                projected = {'txid': value['txid']}
            elif route == execution.ROUTES['exchange.cancel']:
                if type(value.get('count')) is not int or value['count'] != 1: raise ValueError()
                projected = {'count': 1}
            else:
                if len(value) != 1: raise ValueError()
                key = next(iter(value))
                if not execution.order_id(key) or type(value[key]) is not dict: raise ValueError()
                order = value[key]
                if order.get('status') not in ('open', 'closed', 'canceled', 'expired'): raise ValueError()
                execution.number(order['vol'], True); execution.number(order['vol_exec'], True)
                projected = {key: {name: order[name] for name in ('status', 'vol', 'vol_exec')}}
            return {'error': [], 'result': projected}
        except Exception:
            raise CustodyDenied('KRAKEN_PROVIDER_RESPONSE_REJECTED') from None
