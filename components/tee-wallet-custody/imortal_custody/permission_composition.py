"""Explicit read-only provider assembly for a protected runtime factory.

No listeners, credentials from config, default venues, network requests or live
activation. Call only inside the measured, request-owned production factory.
"""
from types import MappingProxyType
from .common import CustodyDenied,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .anchored_records import AnchoredPrivateRecordRepository
from . import kraken_permissions as kraken
from . import bybit_permissions as bybit
from . import kucoin_permissions as kucoin
from . import coinbase_permissions as coinbase
from . import binance_permissions as binance
from . import lbank_permissions as lbank

_PROFILES = MappingProxyType({'kraken': kraken, 'bybit': bybit, 'kucoin': kucoin, 'coinbase': coinbase, 'binance': binance, 'lbank': lbank})
READ_ACTIONS = frozenset({'exchange.probe', 'exchange.permissions'})


class PermissionCredentialRouter:
    """Fixed dispatch: no caller-selected implementation or generic fallback."""
    def __init__(self, adapters):
        expected = {module.ROUTE: cls for module, cls in (
            (kraken, kraken.KrakenPermissionCredentials),
            (bybit, bybit.BybitPermissionCredentials),
            (kucoin, kucoin.KucoinPermissionCredentials),
            (coinbase, coinbase.CoinbasePermissionCredentials),
            (binance, binance.BinancePermissionCredentials),
            (lbank, lbank.LbankPermissionCredentials))}
        if (type(adapters) is not dict or not adapters or any(type(key)is not str for key in adapters) or not set(adapters) <= set(expected)
                or any(type(adapter) is not expected[route] for route, adapter in adapters.items())):
            raise CustodyDenied('PROTECTED_PERMISSION_ROUTER_REQUIRED')
        self._adapters = MappingProxyType(dict(adapters))

    def headers_for(self, request, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request = snapshot_public_json(request)
            if (type(request) is not dict or type(request.get('route')) is not str
                    or request['route'] not in self._adapters or not callable(authorize)):
                raise ValueError()
            return self._adapters[request['route']].headers_for(request, authorize=authorize)
        except Exception:
            raise CustodyDenied('PROTECTED_PERMISSION_CREDENTIALS_DENIED') from None


    def signed_query_for(self, request, payload, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request, payload = snapshot_public_json([request, payload])
            if (type(request) is not dict or request.get('route') != binance.ROUTE
                    or binance.ROUTE not in self._adapters or not callable(authorize)):
                raise ValueError()
            return self._adapters[binance.ROUTE].signed_query_for(request, payload, authorize=authorize)
        except Exception:
            raise CustodyDenied('PROTECTED_PERMISSION_CREDENTIALS_DENIED') from None


    def signed_form_for(self, request, payload, *, authorize):
        require_accepted_treasury_jit_signing()
        try:
            request, payload = snapshot_public_json([request, payload])
            if (type(request) is not dict or request.get('route') != lbank.ROUTE
                    or lbank.ROUTE not in self._adapters or not callable(authorize)):
                raise ValueError()
            return self._adapters[lbank.ROUTE].signed_form_for(request, payload, authorize=authorize)
        except Exception:
            raise CustodyDenied('PROTECTED_PERMISSION_CREDENTIALS_DENIED') from None


class PermissionComposition:
    """Maps to copy into explicit transport/workflow/SNP runtime constructors."""
    def __init__(self, *, records, registries, pins, clock_ms, coinbase_signer=None):
        try:
            pins=snapshot_public_json(pins)
            if (not isinstance(records, AnchoredPrivateRecordRepository)
                    or type(registries) is not dict or not registries or any(type(key)is not str for key in registries)
                    or not set(registries) <= set(_PROFILES)
                    or type(pins) is not dict or set(pins) != set(registries)
                    or not callable(clock_ms)):
                raise ValueError()
            routes, handlers, credentials = {}, {}, {}
            # Validate every public route and registry before constructing adapters.
            for venue, registry in registries.items():
                module = _PROFILES[venue]
                if (type(pins[venue]) is not dict
                        or set(pins[venue]) != {'peer_ip', 'certificate_sha256', 'policy_digest'}
                        or any(not callable(getattr(registry, name, None)) for name in
                               ('binding_for_egress', 'is_current', 'prepare_permission_egress'))):
                    raise ValueError()
                routes[module.ROUTE] = module.candidate_permission_route(**snapshot_public_json(pins[venue]))
            for venue, registry in registries.items():
                if venue == 'kraken':
                    credential = kraken.KrakenPermissionCredentials(records=records, registry=registry)
                    handler = kraken.KrakenPermissionHandler(registry=registry)
                elif venue == 'bybit':
                    credential = bybit.BybitPermissionCredentials(records=records, registry=registry, clock_ms=clock_ms)
                    handler = bybit.BybitPermissionHandler(registry=registry)
                elif venue == 'kucoin':
                    credential = kucoin.KucoinPermissionCredentials(records=records, registry=registry, clock_ms=clock_ms)
                    handler = kucoin.KucoinPermissionHandler(registry=registry)
                elif venue == 'coinbase':
                    credential = coinbase.CoinbasePermissionCredentials(records=records, registry=registry, clock_ms=clock_ms, signer=coinbase_signer)
                    handler = coinbase.CoinbasePermissionHandler(registry=registry)
                elif venue == 'binance':
                    credential = binance.BinancePermissionCredentials(records=records, registry=registry, clock_ms=clock_ms)
                    handler = binance.BinancePermissionHandler(registry=registry)
                else:
                    credential = lbank.LbankPermissionCredentials(records=records, registry=registry, clock_ms=clock_ms)
                    handler = lbank.LbankPermissionHandler(registry=registry)
                credentials[_PROFILES[venue].ROUTE] = credential
                handlers[venue] = handler
            self.routes = MappingProxyType(routes)
            self.handlers = MappingProxyType(handlers)
            self.enabled_actions = MappingProxyType({venue: READ_ACTIONS for venue in handlers})
            self.credentials = PermissionCredentialRouter(credentials)
        except Exception:
            raise CustodyDenied('PROTECTED_PERMISSION_COMPOSITION_REQUIRED') from None
