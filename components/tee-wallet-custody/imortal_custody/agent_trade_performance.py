"""Protected projection of an authoritative, complete active-allocation read."""
import re

from .common import CustodyDenied, digest, snapshot_public_json
from .trading_catalog import VENUES

_SCOPE = {'requestId', 'accountId', 'agentId', 'ownerDeviceId', 'sessionId'}
_ROW = {'allocationRef', 'exchangeId', 'bindingRef', 'currency', 'principalMinor', 'pnlMinor', 'observedAt'}
_MAX_AGE_MS = 30000


def _inventory_bindings(inventory, scope_digest):
    if (type(inventory) is not dict or set(inventory) != {'scopeDigest', 'allocations', 'revision'}
            or inventory['scopeDigest'] != scope_digest or not _valid_ref(inventory['revision'])
            or type(inventory['allocations']) is not list or len(inventory['allocations']) > 128):
        raise ValueError()
    bindings = {}
    for allocation in inventory['allocations']:
        if (type(allocation) is not dict or set(allocation) != {'allocationRef', 'exchangeId', 'bindingRef'}
                or not _valid_ref(allocation['allocationRef']) or allocation['allocationRef'] in bindings
                or not _valid_ref(allocation['bindingRef']) or type(allocation['exchangeId']) is not str
                or allocation['exchangeId'] not in VENUES):
            raise ValueError()
        bindings[allocation['allocationRef']] = allocation['exchangeId'], allocation['bindingRef']
    return bindings


def _valid_ref(value):
    return type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None and value != '0' * 64


def _require_performance_scope(command):
    if (type(command) is not dict or set(command) != _SCOPE
            or any(type(value) is not str or re.fullmatch(r'[-A-Za-z0-9_:.]{1,160}', value) is None
                   for value in command.values())):
        raise ValueError()


def _valid_performance_row(row):
    return (type(row) is dict and set(row) == _ROW
            and type(row['currency']) is str and re.fullmatch(r'[A-Z]{3}', row['currency']) is not None
            and type(row['principalMinor']) is str
            and re.fullmatch(r'0|[1-9][0-9]{0,14}', row['principalMinor']) is not None
            and type(row['pnlMinor']) is str
            and re.fullmatch(r'0|-?[1-9][0-9]{0,14}', row['pnlMinor']) is not None
            and type(row['observedAt']) is int and 0 <= row['observedAt'] < 2**53)


def read_agent_trade_performance(command, *, authorize, read_inventory, read_ledger, clock_ms):
    try:
        command = snapshot_public_json(command)
        _require_performance_scope(command)
        last = -1

        def current():
            nonlocal last
            if authorize(dict(command)) is not True:
                raise ValueError()
            now = clock_ms()
            if type(now) is not int or not 0 <= now < 2**53 or now < last:
                raise ValueError()
            last = now
            return now

        scope_digest = digest(command)
        current()
        inventory = snapshot_public_json(read_inventory(dict(command)))
        bindings = _inventory_bindings(inventory, scope_digest)
        current()
        ledger = snapshot_public_json(read_ledger(dict(command), snapshot_public_json(inventory)))
        now = current()
        if (type(ledger) is not dict or set(ledger) not in (
                {'scopeDigest', 'revision', 'rows'},
                {'scopeDigest', 'revision', 'rows', 'observedAt'})
                or ledger['scopeDigest'] != scope_digest or ledger['revision'] != inventory['revision']
                or type(ledger['rows']) is not list or len(ledger['rows']) != len(bindings)):
            raise ValueError()
        rows = ledger['rows']
        if snapshot_public_json(read_inventory(dict(command))) != inventory:
            raise ValueError()
        if not rows:
            observed = ledger.get('observedAt')
            if type(observed) is not int or not 0 <= observed <= now or current() - observed > _MAX_AGE_MS:
                raise ValueError()
            return {'scopeDigest': scope_digest, 'rows': [], 'observedAt': observed}
        if 'observedAt' in ledger:
            raise ValueError()
        seen, currencies = set(), set()
        for row in rows:
            if (not _valid_performance_row(row)
                    or type(row['allocationRef']) is not str or row['allocationRef'] not in bindings
                    or (row['exchangeId'], row['bindingRef']) != bindings[row['allocationRef']]
                    or row['allocationRef'] in seen
                    or row['observedAt'] > now
                    or now - row['observedAt'] > _MAX_AGE_MS):
                raise ValueError()
            seen.add(row['allocationRef'])
            currencies.add(row['currency'])
        if len(currencies) != 1 or current() - min(row['observedAt'] for row in rows) > _MAX_AGE_MS:
            raise ValueError()
        return {'scopeDigest': scope_digest,
                'rows': [{key: value for key, value in row.items() if key not in ('exchangeId', 'bindingRef')} for row in rows]}
    except Exception:
        raise CustodyDenied('AGENT_TRADE_PERFORMANCE_UNAVAILABLE') from None


class AgentTradeVenueLedger:
    """Read only the allocations assigned to each explicitly installed venue."""

    def __init__(self, *, readers, clock_ms, authorize_allocation):
        if (type(readers) is not dict or not callable(clock_ms) or not callable(authorize_allocation)
                or any(type(venue) is not str or venue not in VENUES or not callable(reader)
                       for venue, reader in readers.items())):
            raise CustodyDenied('AGENT_TRADE_PERFORMANCE_UNAVAILABLE')
        self._readers = dict(readers)
        self._clock_ms = clock_ms
        self._authorize_allocation = authorize_allocation

    def read(self, command, inventory, *, authorize):
        try:
            command, inventory = snapshot_public_json([command, inventory])
            _require_performance_scope(command)
            scope_digest = digest(command)
            _inventory_bindings(inventory, scope_digest)
            if authorize(dict(command)) is not True:
                raise ValueError()
            groups = {}
            for allocation in inventory['allocations']:
                groups.setdefault(allocation['exchangeId'], []).append(allocation)
            ports = {venue: self._readers[venue] for venue in groups}
            rows = []
            active_venue = None
            def check_current(venue, reader, allocations):
                return lambda: (active_venue == venue and self._readers.get(venue) is reader
                                and authorize(dict(command)) is True
                                and all(self._authorize_allocation(dict(command), inventory['revision'],
                                                                   dict(allocation)) is True
                                        for allocation in allocations)
                                and authorize(dict(command)) is True
                                and self._readers.get(venue) is reader)

            for venue, allocations in groups.items():
                reader = ports[venue]
                current = check_current(venue, reader, allocations)
                active_venue = venue
                try:
                    if not current():
                        raise ValueError()
                    supplied = snapshot_public_json(reader(dict(command), inventory['revision'],
                                                           snapshot_public_json(allocations), authorize=current))
                    expected = {(row['allocationRef'], row['bindingRef']) for row in allocations}
                    if (type(supplied) is not list or len(supplied) != len(expected)
                            or any(not _valid_performance_row(row) or row['exchangeId'] != venue
                                   for row in supplied)
                            or {(row['allocationRef'], row['bindingRef']) for row in supplied} != expected
                            or not current()):
                        raise ValueError()
                finally:
                    active_venue = None
                rows.extend(supplied)
            if len({row['currency'] for row in rows}) > 1:
                raise ValueError()
            ledger = {'scopeDigest': scope_digest, 'revision': inventory['revision'], 'rows': rows}
            for venue, allocations in groups.items():
                if (self._readers.get(venue) is not ports[venue]
                        or not all(self._authorize_allocation(dict(command), inventory['revision'],
                                                              dict(allocation)) is True
                                   for allocation in allocations)):
                    raise ValueError()
            now = self._clock_ms()
            if (type(now) is not int or not 0 <= now < 2**53
                    or any(not 0 <= now - row['observedAt'] <= _MAX_AGE_MS for row in rows)):
                raise ValueError()
            if not rows:
                ledger['observedAt'] = now
            if (authorize(dict(command)) is not True
                    or any(self._readers.get(venue) is not reader for venue, reader in ports.items())):
                raise ValueError()
            return ledger
        except Exception:
            raise CustodyDenied('AGENT_TRADE_PERFORMANCE_UNAVAILABLE') from None
