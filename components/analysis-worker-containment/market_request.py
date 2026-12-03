"""I_Mortal public market-page wire contract; validation ONLY, not admission.

Trusted broker composition must independently authenticate the channel and resolve
catalog/page references against its approved per-account registry. This module
opens no transport, resolves no destination and grants no execution authority.
Never expose Python objects/callbacks or this operator source loader to a model.
"""
import json
import re

_FIELDS = {'protocol', 'request_id', 'operation', 'catalog_id', 'page_token'}
_ID = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}', re.ASCII)
_REQUEST = re.compile(r'[a-f0-9]{32}', re.ASCII)
_PAGE = re.compile(r'[A-Za-z0-9_-]{1,128}', re.ASCII)


def _deny():
    raise ValueError('PUBLIC_MARKET_REQUEST_INVALID') from None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _deny()
        result[key] = value
    return result


def parse_market_request(wire):
    """Return fresh validated public fields; a valid request is NOT authorized.

    Only exact bounded UTF-8 JSON bytes are accepted. Catalog identifiers are
    registry references, not proof of venue/network support. Page tokens must
    separately be checked for account/catalog/snapshot binding and expiration.
    """
    if type(wire) is not bytes or not 1 <= len(wire) <= 2048:
        _deny()
    try:
        text = wire.decode('utf-8', errors='strict')
        value = json.loads(text, object_pairs_hook=_unique)
        if type(value) is not dict or set(value) != _FIELDS:
            _deny()
        if any(type(v) is not str for v in value.values()):
            _deny()
        if (value['protocol'] != 'imortal-public-market-request-v1'
                or value['operation'] != 'market-page'
                or _REQUEST.fullmatch(value['request_id']) is None
                or _ID.fullmatch(value['catalog_id']) is None
                or value['page_token'] != '' and _PAGE.fullmatch(value['page_token']) is None):
            _deny()
        if json.dumps(value, ensure_ascii=True, separators=(',', ':')) != text:
            _deny()
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        _deny()


def parse_market_response(wire, request_wire, *, expected_snapshot_id=None):
    """Validate normalized public broker output; never parse raw provider output.

    Native broker composition supplies the admitted request and, on later pages,
    its own snapshot binding. These strings are not authentication evidence.
    Identifiers refer to broker registries; no display HTML, URLs or free-form
    instructions cross this minimal catalog boundary. Registry/provenance checks,
    page-token ownership, replay/cycle limits and response framing remain external.
    """
    def invalid():
        raise ValueError('PUBLIC_MARKET_RESPONSE_INVALID') from None

    if type(wire) is not bytes or not 1 <= len(wire) <= 65536:
        invalid()
    try:
        request = parse_market_request(request_wire)
        if expected_snapshot_id is not None and (
                type(expected_snapshot_id) is not str
                or _ID.fullmatch(expected_snapshot_id) is None):
            invalid()
        if bool(request['page_token']) != (expected_snapshot_id is not None):
            invalid()
        text = wire.decode('utf-8', errors='strict')
        value = json.loads(text, object_pairs_hook=_unique)
        fields = {'protocol', 'request_id', 'catalog_id', 'snapshot_id',
                  'status', 'markets', 'next_page_token'}
        if type(value) is not dict or set(value) != fields:
            invalid()
        if any(type(value[k]) is not str for k in fields - {'markets'}):
            invalid()
        if (value['protocol'] != 'imortal-public-market-response-v1'
                or value['request_id'] != request['request_id']
                or value['catalog_id'] != request['catalog_id']
                or value['status'] not in ('available', 'stale', 'unavailable')
                or type(value['markets']) is not list or len(value['markets']) > 200):
            invalid()
        snapshot, token = value['snapshot_id'], value['next_page_token']
        if value['status'] == 'unavailable':
            if snapshot or token or value['markets']:
                invalid()
        else:
            if _ID.fullmatch(snapshot) is None:
                invalid()
            if expected_snapshot_id is not None and snapshot != expected_snapshot_id:
                invalid()
            if token and (_PAGE.fullmatch(token) is None
                          or token == request['page_token'] or not value['markets']):
                invalid()
            if value['status'] == 'stale' and token:
                invalid()
        seen = set()
        for market in value['markets']:
            if type(market) is not dict or set(market) != {'market_id', 'base_asset_id', 'quote_asset_id'}:
                invalid()
            if any(type(v) is not str or _ID.fullmatch(v) is None for v in market.values()):
                invalid()
            if market['market_id'] in seen or market['base_asset_id'] == market['quote_asset_id']:
                invalid()
            seen.add(market['market_id'])
        if json.dumps(value, ensure_ascii=True, separators=(',', ':')) != text:
            invalid()
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        invalid()


class MarketPagination:
    """Trusted broker-owned, single-owner traversal; NOT an auth/session issuer.

    Account IDs/time come from the independently admitted broker, never the wire.
    Caller must serialize access; no async callbacks or I/O occur during accept.
    State is disposable: restart loses it and must require a fresh first page.
    This enforces public-data traversal limits, not durable signing reservations.
    """
    __slots__ = ('_account', '_catalog', '_last', '_expires', '_snapshot',
                 '_next', '_tokens', '_requests', '_markets', '_pages', '_closed')

    def __init__(self, *, account_id, catalog_id, started_ms, expires_ms):
        if (type(account_id) is not str or _ID.fullmatch(account_id) is None
                or type(catalog_id) is not str or _ID.fullmatch(catalog_id) is None
                or type(started_ms) is not int or type(expires_ms) is not int
                or not 0 <= started_ms < expires_ms <= started_ms + 60000):
            raise ValueError('PUBLIC_MARKET_PAGINATION_INVALID') from None
        self._account, self._catalog = account_id, catalog_id
        self._last, self._expires = started_ms, expires_ms
        self._snapshot, self._next = None, ''
        self._tokens, self._requests, self._markets = set(), set(), set()
        self._pages, self._closed = 0, False

    def __repr__(self):
        return '<I_Mortal public market pagination; broker state redacted>'

    def close(self):
        self._closed = True
        self._tokens.clear(); self._requests.clear(); self._markets.clear()
        self._account = self._catalog = self._snapshot = self._next = None

    def _admit_request(self, request_wire, *, account_id, now_ms):
        """Trusted single-owner preflight, not an external authentication port."""
        def invalid():
            raise ValueError('PUBLIC_MARKET_PAGINATION_INVALID') from None
        if self._closed:
            invalid()
        if type(now_ms) is not int or now_ms < self._last or now_ms >= self._expires:
            self.close(); invalid()
        self._last = now_ms
        if type(account_id) is not str or account_id != self._account:
            invalid()
        try:
            request = parse_market_request(request_wire)
            if (request['catalog_id'] != self._catalog
                    or request['page_token'] != self._next
                    or request['request_id'] in self._requests or self._pages >= 100):
                invalid()
            return request
        except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
            invalid()

    def accept(self, response_wire, request_wire, *, account_id, now_ms):
        """Validate/commit a page; use MarketPageReservation before dispatch.

        Completion does not prove complete coverage, market legitimacy, current
        account authorization or production isolation. Broker checks remain needed.
        """
        def invalid():
            raise ValueError('PUBLIC_MARKET_PAGINATION_INVALID') from None
        try:
            request = self._admit_request(request_wire, account_id=account_id, now_ms=now_ms)
            response = parse_market_response(response_wire, request_wire,
                                             expected_snapshot_id=self._snapshot)
            token = response['next_page_token']
            ids = {row['market_id'] for row in response['markets']}
            if (ids & self._markets or len(self._markets) + len(ids) > 20000
                    or token and (token in self._tokens or self._pages + 1 >= 100)):
                invalid()
            # No user callbacks, awaits or external effects before/after commit.
            self._pages += 1
            self._requests.add(request['request_id'])
            self._markets.update(ids)
            if token:
                self._tokens.add(token)
                self._snapshot, self._next = response['snapshot_id'], token
            else:
                self.close()
            return response
        except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
            invalid()


class MarketPageReservation:
    """Disposable public-data preflight/finish state; no dispatch or auth grant.

    Trusted broker use only, serialized by its supervisor. begin() returns public
    registry references, never provider cursors, credentials or an execution
    capability. Call finish() after bounded I/O and independent current admission.
    Cancellation/failed finish is terminal; no hidden retry or stale result reuse.
    """
    __slots__ = ('_state', '_pending', '_closed')

    def __init__(self, *, account_id, catalog_id, started_ms, expires_ms):
        self._state = MarketPagination(account_id=account_id, catalog_id=catalog_id,
                                       started_ms=started_ms, expires_ms=expires_ms)
        self._pending, self._closed = None, False

    def __repr__(self):
        return '<I_Mortal public market reservation; broker state redacted>'

    def close(self):
        self._closed = True
        self._pending = None
        self._state.close()

    def begin(self, request_wire, *, account_id, now_ms):
        if self._closed or self._pending is not None:
            raise ValueError('PUBLIC_MARKET_RESERVATION_INVALID') from None
        try:
            request = self._state._admit_request(request_wire, account_id=account_id, now_ms=now_ms)
            self._pending = request_wire  # exact immutable bytes, already bounded
            return dict(catalog_id=request['catalog_id'], page_token=request['page_token'],
                        snapshot_id=self._state._snapshot)
        except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
            # Invalid preflight cannot dispatch or corrupt a pending request.
            raise ValueError('PUBLIC_MARKET_RESERVATION_INVALID') from None

    def finish(self, response_wire, *, account_id, now_ms):
        if self._closed or self._pending is None:
            raise ValueError('PUBLIC_MARKET_RESERVATION_INVALID') from None
        try:
            response = self._state.accept(response_wire, self._pending,
                                          account_id=account_id, now_ms=now_ms)
            self._pending = None
            if not response['next_page_token']:
                self.close()
            return response
        except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
            self.close()
            raise ValueError('PUBLIC_MARKET_RESERVATION_INVALID') from None
