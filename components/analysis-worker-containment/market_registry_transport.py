"""I_Mortal broker-only registry/transport composition candidate.

No actual transport or scope authority is implemented. Native composition must
resolve scope from the exact current admission and enforce provider/TLS/address
policy. No callbacks, leases, cursors or scope objects may enter model data.
"""
import asyncio
from inspect import iscoroutinefunction
from dataclasses import dataclass
import hashlib
import json
import re
import time

from market_dispatch import MarketAdmission
from market_page_registry import MarketPageRegistry, MarketPagePublication
from market_request import parse_market_request, parse_market_response


def _deny():
    raise ValueError('PUBLIC_MARKET_BROKER_REQUIRED') from None


@dataclass(frozen=True, slots=True, repr=False)
class MarketPageScope:
    account_id: str
    catalog_id: str
    snapshot_id: str
    epoch_id: str
    expires_ms: int


@dataclass(frozen=True, slots=True, repr=False)
class NativePublicPage:
    response: bytes  # Normalized schema; next_page_token must be empty.
    next_cursor: bytes  # Broker internal; never copied into response.


class RegistryMarketFetch:
    """Install fetch_page only in the trusted dispatcher's native composition.

    scope_for(admission) independently resolves approved native catalog/epoch
    scope. transport(admission, scope, wire, cursor, require_current) must check
    currentness before effects and return normalized public bytes plus internal
    cursor bytes. No generic URL/header/provider selector is accepted here.
    """
    def __init__(self, *, registry, scope_for, transport,
                 wall_ms=lambda: time.time_ns() // 1_000_000):
        if (type(registry) is not MarketPageRegistry
                or not iscoroutinefunction(scope_for)
                or not iscoroutinefunction(transport) or not callable(wall_ms)):
            _deny()
        self._registry, self._scope, self._transport, self._wall = registry, scope_for, transport, wall_ms

    async def fetch_page(self, admission, wire, require_current):
        lease, publication, handed_off = None, None, False
        try:
            if type(admission) is not MarketAdmission or not iscoroutinefunction(require_current):
                _deny()
            request = parse_market_request(wire)
            if (request['catalog_id'] != admission.catalog_id or request['request_id'] != admission.request_id
                    or hashlib.sha256(wire).hexdigest() != admission.request_sha256
                    or bool(request['page_token']) != (admission.snapshot_id is not None)):
                _deny()
            if await require_current() is not True:
                _deny()
            scope = await self._scope(admission)
            if await require_current() is not True:
                _deny()
            now = self._wall()
            if (type(scope) is not MarketPageScope
                    or any(type(value) is not str or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', value) is None
                        for value in (scope.account_id, scope.catalog_id, scope.snapshot_id, scope.epoch_id))
                    or scope.account_id != admission.account_id or scope.catalog_id != admission.catalog_id
                    or scope.epoch_id != admission.epoch_id
                    or type(now) is not int or now < 0 or type(scope.expires_ms) is not int
                    or type(admission.expires_ms) is not int or now >= admission.expires_ms
                    or not now < scope.expires_ms <= now + 60000
                    or admission.snapshot_id is not None and admission.snapshot_id != scope.snapshot_id):
                _deny()
            binding = dict(account_id=scope.account_id, catalog_id=scope.catalog_id,
                           snapshot_id=scope.snapshot_id, epoch_id=scope.epoch_id)
            cursor = None
            if request['page_token']:
                lease = self._registry.reserve(request['page_token'], **binding,
                    request_id=request['request_id'], now_ms=now)
                cursor = self._registry.cursor_for(lease, now_ms=now)
            elif admission.snapshot_id is not None:
                _deny()
            if await require_current() is not True:
                _deny()
            page = await self._transport(admission, scope, wire, cursor, require_current)
            if await require_current() is not True:
                _deny()
            if (type(page) is not NativePublicPage or type(page.next_cursor) is not bytes
                    or len(page.next_cursor) > 2048):
                _deny()
            data = parse_market_response(page.response, wire, expected_snapshot_id=admission.snapshot_id)
            if (data['next_page_token'] or data['status'] != 'unavailable' and data['snapshot_id'] != scope.snapshot_id
                    or page.next_cursor and (data['status'] != 'available' or not data['markets'])):
                _deny()
            now = self._wall()
            if type(now) is not int or now < 0 or now >= scope.expires_ms:
                _deny()
            if lease is not None:
                token = self._registry.finish(lease, next_cursor=page.next_cursor, now_ms=now)
                lease = None
            elif page.next_cursor:
                token = self._registry.start(**binding, cursor=page.next_cursor,
                                            now_ms=now, expires_ms=scope.expires_ms)
            else:
                token = ''
            data['next_page_token'] = token
            response = json.dumps(data, ensure_ascii=True, separators=(',', ':')).encode('ascii')
            publication = MarketPagePublication(self._registry, response, token)
            parse_market_response(response, wire, expected_snapshot_id=admission.snapshot_id)
            handed_off = True
            return publication
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            if lease is not None:
                self._registry.abort(lease)
            if publication is not None and not handed_off:
                publication.abort()
