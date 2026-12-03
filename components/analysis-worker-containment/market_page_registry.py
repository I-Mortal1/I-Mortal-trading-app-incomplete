"""I_Mortal disposable trusted page-reference registry candidate.

Native broker only: never expose this object, its leases or provider cursors to
models. No authentication, network, files, credentials or signing implementation.
All scope/time inputs must come from accepted native admission, not model fields.
Single event-loop/thread owner; restart loses every reference and requires a
fresh first page. This is NOT durable transaction replay storage.
"""
import hashlib
import math
import re
import secrets
import time


def _deny():
    raise ValueError('PUBLIC_MARKET_PAGE_REFERENCE_REQUIRED') from None


def _identity(value):
    if type(value) is not str or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', value) is None:
        _deny()
    return value


def _cursor(value):
    if type(value) is not bytes or len(value) > 2048:
        _deny()
    return value


class _Lease:
    __slots__ = ()

    def __repr__(self):
        return '<I_Mortal broker-owned page lease; redacted>'


class MarketPagePublication:
    """Broker-local staged public bytes; never serialized or given to a model.

    Only dispatcher commit may return the bytes. Abort retires the exact owned
    record, never a later replacement. This is local fencing, not IPC delivery
    acknowledgment, independent authorization or durable atomic publication.
    """
    __slots__ = ('_registry', '_record', '_reference', '_response', '_state')

    def __init__(self, registry, response, reference):
        if (type(registry) is not MarketPageRegistry or type(response) is not bytes
                or type(reference) is not str):
            _deny()
        record = registry._tokens.get(reference) if reference else None
        if reference and record is None:
            _deny()
        if not 1 <= len(response) <= 65536:
            if record is not None:
                registry._drop(record)
            _deny()
        self._registry, self._record, self._reference = registry, record, reference
        self._response, self._state = response, 'pending'

    def __repr__(self):
        return '<I_Mortal broker-owned staged public response; redacted>'

    @property
    def response(self):
        if self._state != 'pending':
            _deny()
        return self._response

    def commit(self, *, now_ms):
        if self._state != 'pending':
            _deny()
        try:
            self._registry._time(now_ms)
            if self._reference and self._registry._tokens.get(self._reference) is not self._record:
                _deny()
            self._state = 'committed'
            return self._response
        except Exception:
            self.abort()
            _deny()

    def abort(self):
        if self._state != 'pending':
            return
        self._state = 'aborted'
        if self._reference and self._registry._tokens.get(self._reference) is self._record:
            self._registry._drop(self._record)


class MarketPageRegistry:
    """Bounded public-data state, not an authority/capability issuer.

    start follows a successfully committed first page. reserve consumes the
    reference before upstream I/O; failed/uncertain work must abort its lease.
    finish follows schema validation and independent current authorization.
    Provider cursors are returned only to the trusted native transport caller.
    """
    def __init__(self, *, monotonic=time.monotonic):
        if not callable(monotonic):
            _deny()
        self._records, self._tokens, self._leases = {}, {}, {}
        self._last, self._closed = -1, False
        self._clock, self._last_tick = monotonic, -1

    def __repr__(self):
        return '<I_Mortal broker page registry; redacted>'

    def _drop(self, record):
        if not record:
            return
        self._records.pop(record['owner'], None)
        self._tokens.pop(record['token'], None)
        self._leases.pop(record['lease'], None)
        record.clear()

    def _time(self, now_ms):
        try:
            tick = self._clock()
        except Exception:
            self.close()
            _deny()
        if (self._closed or type(now_ms) is not int or now_ms < 0 or now_ms < self._last
                or type(tick) not in (int, float) or not math.isfinite(tick) or tick < 0 or tick < self._last_tick):
            self.close()
            _deny()
        self._last, self._last_tick = now_ms, tick
        for record in tuple(self._records.values()):
            if now_ms >= record['expires'] or tick >= record['tick_expires']:
                self._drop(record)

    def close(self):
        self._closed = True
        for record in tuple(self._records.values()):
            self._drop(record)

    def _issue(self, record):
        for _ in range(4):
            token = secrets.token_urlsafe(32)  # Public opaque reference, NOT a key.
            if token not in self._tokens and token not in record['references']:
                record['references'].add(token)
                record['token'] = token
                self._tokens[token] = record
                return token
        self._drop(record)
        _deny()

    def start(self, *, account_id, catalog_id, snapshot_id, epoch_id,
              cursor, now_ms, expires_ms):
        self._time(now_ms)
        scope = tuple(_identity(v) for v in (account_id, catalog_id, snapshot_id, epoch_id))
        cursor = _cursor(cursor)
        if (not cursor or type(expires_ms) is not int
                or not now_ms < expires_ms <= now_ms + 60000 or len(self._records) >= 256):
            _deny()
        owner = object()
        record = dict(owner=owner, scope=scope, cursor=cursor, expires=expires_ms,
                      token='', lease=None, pages=1, requests=set(),
                      tick_expires=self._last_tick + (expires_ms - now_ms) / 1000,
                      references=set(), cursors={hashlib.sha256(cursor).digest()})
        self._records[owner] = record
        return self._issue(record)

    def reserve(self, reference, *, account_id, catalog_id, snapshot_id, epoch_id,
                request_id, now_ms):
        self._time(now_ms)
        scope = tuple(_identity(v) for v in (account_id, catalog_id, snapshot_id, epoch_id))
        if (type(reference) is not str or re.fullmatch(r'[A-Za-z0-9_-]{43}', reference) is None
                or type(request_id) is not str or re.fullmatch(r'[a-f0-9]{32}', request_id) is None):
            _deny()
        record = self._tokens.get(reference)
        if record is None or record['scope'] != scope:
            _deny()  # A foreign scope cannot consume another account's token.
        if request_id in record['requests'] or record['pages'] >= 100:
            self._drop(record)
            _deny()
        self._tokens.pop(reference)
        record['token'] = ''
        record['requests'].add(request_id)
        lease = _Lease()
        record['lease'] = lease
        self._leases[lease] = record
        return lease

    def cursor_for(self, lease, *, now_ms):
        self._time(now_ms)
        record = self._leases.get(lease) if type(lease) is _Lease else None
        if record is None:
            _deny()
        return record['cursor']  # Broker-internal immutable bytes, never response data.

    def finish(self, lease, *, next_cursor, now_ms):
        self._time(now_ms)
        record = self._leases.get(lease) if type(lease) is _Lease else None
        if record is None:
            _deny()
        try:
            cursor = _cursor(next_cursor)
            fingerprint = hashlib.sha256(cursor).digest()
            if cursor and (fingerprint in record['cursors'] or record['pages'] + 1 >= 100):
                _deny()
            self._leases.pop(lease)
            record['lease'] = None
            record['pages'] += 1
            if not cursor:
                self._drop(record)
                return ''
            record['cursor'] = cursor
            record['cursors'].add(fingerprint)
            return self._issue(record)
        except Exception:
            self._drop(record)
            _deny()

    def abort(self, lease):
        record = self._leases.get(lease) if type(lease) is _Lease else None
        if record is not None:
            self._drop(record)
