"""In-process agent controls for a measured native host."""
from .agent_grant_retirement import execute_agent_stop
from .agent_trade_performance import AgentTradeVenueLedger, read_agent_trade_performance
from .common import CustodyDenied, digest, snapshot_public_json
from .cex_binding_commit import CexLinkHostGateway, authorize_cex_dashboard_allocation
from .dex_execution_admission import DEX_VENUES
from .trading_catalog import VENUES
from .trading_subject import snapshot_trading_subject
import re
from .journal import AuthorizationJournal


class ExchangeHostGateway:
    """Dispatch account linking and agent controls on the same admitted host."""

    def __init__(self, *, cex_links, agent_trades):
        if type(cex_links) is not CexLinkHostGateway or type(agent_trades) is not AgentTradeNativePorts:
            raise CustodyDenied('EXCHANGE_HOST_COMPOSITION_REQUIRED')
        self._cex_links = cex_links
        self._agent_trades = agent_trades

    def invoke(self, method, command, *, channel_current):
        if type(method) is not str or not callable(channel_current):
            raise CustodyDenied('EXCHANGE_HOST_REQUEST_DENIED')
        if method in ('startExistingCexAccount', 'readExistingCexLinkStatus'):
            invoke, gateway = CexLinkHostGateway.invoke, self._cex_links
        elif method in ('revokeTradingConnection', 'readAgentTradePerformance',
                        'readStoppableConnections', 'stopDiscoveredConnection'):
            invoke, gateway = AgentTradeNativePorts.invoke, self._agent_trades
        else:
            raise CustodyDenied('EXCHANGE_HOST_REQUEST_DENIED')
        try:
            if channel_current() is not True:
                raise ValueError()
            result = invoke(gateway, method, command, channel_current=channel_current)
            if channel_current() is not True:
                raise ValueError()
            return result
        except CustodyDenied:
            raise
        except Exception:
            raise CustodyDenied('EXCHANGE_HOST_REQUEST_DENIED') from None


def compose_agent_trade_venue_ledger(*, readers, clock_ms, cex_binding_journal,
                                    resolve_cex_binding, authorize_cex_read, authorize_dex_read):
    """Install the CEX binding check at the protected venue-reader boundary."""
    if (type(cex_binding_journal) is not AuthorizationJournal
            or not all(callable(port) for port in
                       (resolve_cex_binding, authorize_cex_read, authorize_dex_read))):
        raise CustodyDenied('AGENT_TRADE_NATIVE_COMPOSITION_REQUIRED')

    def authorize_allocation(scope, revision, allocation):
        if allocation['exchangeId'] in DEX_VENUES:
            return authorize_dex_read(scope, revision, allocation) is True
        return authorize_cex_dashboard_allocation(
            cex_binding_journal, scope, revision, allocation,
            resolve_binding=resolve_cex_binding, authorize=authorize_cex_read,
        )

    return AgentTradeVenueLedger(readers=readers, clock_ms=clock_ms,
                                authorize_allocation=authorize_allocation)


class AgentTradeNativePorts:
    def __init__(self, *, journal, resolve_subject, authorize_stop, disconnect,
                 authorize_read, read_inventory, venue_ledger, clock_ms,
                 authorize_stop_inventory, read_stop_inventory, resolve_stop_connection, stop_worker):
        if (type(journal) is not AuthorizationJournal
                or type(venue_ledger) is not AgentTradeVenueLedger
                or not all(callable(port) for port in (resolve_subject, authorize_stop,
                           disconnect, authorize_read, read_inventory, clock_ms,
                           authorize_stop_inventory, read_stop_inventory,
                           resolve_stop_connection, stop_worker))):
            raise CustodyDenied('AGENT_TRADE_NATIVE_COMPOSITION_REQUIRED')
        self._journal = journal
        self._resolve_subject, self._authorize_stop, self._disconnect = resolve_subject, authorize_stop, disconnect
        self._authorize_read = authorize_read
        self._authorize_stop_inventory = authorize_stop_inventory
        self._read_stop_inventory = read_stop_inventory
        self._resolve_stop_connection = resolve_stop_connection
        self._stop_worker = stop_worker
        self._read_inventory, self._venue_ledger, self._clock_ms = read_inventory, venue_ledger, clock_ms

    def invoke(self, method, command, *, channel_current):
        if type(method) is not str or not callable(channel_current):
            raise CustodyDenied('AGENT_TRADE_NATIVE_REQUEST_DENIED')

        def authorized(port, *args):
            return (channel_current() is True and port(*args) is True
                    and channel_current() is True)

        if method == 'revokeTradingConnection':
            result = execute_agent_stop(
                self._journal, command, resolve_subject=self._resolve_subject,
                authorize=lambda *args: authorized(self._authorize_stop, *args),
                disconnect=self._disconnect, clock_ms=self._clock_ms,
            )
        elif method == 'readAgentTradePerformance':
            result = read_agent_trade_performance(
                command, authorize=lambda scope: authorized(self._authorize_read, scope),
                read_inventory=self._read_inventory, clock_ms=self._clock_ms,
                read_ledger=lambda scope, inventory: self._venue_ledger.read(
                    scope, inventory, authorize=lambda exact: authorized(self._authorize_read, exact),
                ),
            )
        elif method == 'readStoppableConnections':
            result = _read_stoppable_connections(
                command, authorize=lambda exact: authorized(self._authorize_stop_inventory, exact),
                read_inventory=self._read_stop_inventory, clock_ms=self._clock_ms,
            )
        elif method == 'stopDiscoveredConnection':
            result = self._stop_discovered_connection(
                command, channel_current=channel_current, authorized=authorized,
            )
        else:
            raise CustodyDenied('AGENT_TRADE_NATIVE_REQUEST_DENIED')
        try:
            if channel_current() is True:
                return result
        except Exception:
            pass
        raise CustodyDenied('AGENT_TRADE_NATIVE_REQUEST_DENIED')


    def _stop_discovered_connection(self, command, *, channel_current, authorized):
        try:
            command = snapshot_public_json(command)
            fields = ('requestId', 'accountId', 'agentId', 'ownerDeviceId', 'sessionId')
            if (type(command) is not dict or set(command) != {*fields, 'connectionId'}
                    or type(command['connectionId']) is not str
                    or re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', command['connectionId']) is None):
                raise ValueError()
            scope = {key: command[key] for key in fields}
            inventory = _read_stoppable_connections(
                scope, authorize=lambda exact: authorized(self._authorize_stop_inventory, exact),
                read_inventory=self._read_stop_inventory, clock_ms=self._clock_ms,
            )
            selected = next((row for row in inventory['connections']
                             if row['connectionId'] == command['connectionId'] and row['mode'] == 'live'), None)
            if selected is None or channel_current() is not True:
                raise ValueError()
            resolved = snapshot_public_json(self._resolve_stop_connection(dict(command)))
            if (channel_current() is not True
                    or type(resolved) is not dict or set(resolved) != {'grantId', 'exchangeId', 'network'}
                    or any(resolved[key] != selected[key] for key in ('exchangeId', 'network'))):
                raise ValueError()
            stop = {**command, **resolved, 'protocol': 'imortal-agent-stop-v1'}
            resolved_subject = snapshot_public_json(self._resolve_subject(dict(stop)))
            if (channel_current() is not True
                    or type(resolved_subject) is not dict or set(resolved_subject) != {'subject', 'exchangeId', 'network'}
                    or any(resolved_subject[key] != stop[key] for key in ('exchangeId', 'network'))):
                raise ValueError()
            subject = snapshot_trading_subject(resolved_subject['subject'])

            def authorize_stop(supplied, exact):
                return (channel_current() is True
                        and snapshot_public_json(self._resolve_subject(dict(stop))) == resolved_subject
                        and authorized(self._authorize_stop, supplied, exact))

            process_stopped = False

            def retire_worker_and_disconnect(supplied, exact, *, authorize):
                nonlocal process_stopped
                if supplied != stop or exact != subject or authorize() is not True:
                    return False
                worker_active = True

                def authorize_worker():
                    return worker_active and authorize() is True

                try:
                    process_stopped = self._stop_worker(dict(stop), authorize=authorize_worker) is True
                except Exception:
                    process_stopped = False
                finally:
                    worker_active = False
                if authorize() is not True:
                    return False
                return self._disconnect(supplied, exact, authorize=authorize)

            receipt = execute_agent_stop(
                self._journal, stop, resolve_subject=lambda _: resolved_subject,
                authorize=authorize_stop, disconnect=retire_worker_and_disconnect, clock_ms=self._clock_ms,
            )
            if receipt['commandDigest'] != digest(stop) or receipt['exchangeDisconnected'] is not True:
                raise ValueError()
            return {'protocol': 'imortal-discovered-agent-stop-v1', 'commandDigest': digest(command),
                    'authorizationRevoked': True, 'exchangeDisconnected': True,
                    'processStopped': process_stopped}
        except Exception:
            raise CustodyDenied('AGENT_TRADE_NATIVE_REQUEST_DENIED') from None


def _read_stoppable_connections(command, *, authorize, read_inventory, clock_ms):
    """Return fresh scope-bound pointers for stop reconciliation."""
    try:
        command = snapshot_public_json(command)
        fields = {'requestId', 'accountId', 'agentId', 'ownerDeviceId', 'sessionId'}
        if (type(command) is not dict or set(command) != fields
                or any(type(value) is not str or re.fullmatch(r'[-A-Za-z0-9_:.]{1,160}', value) is None
                       for value in command.values())
                or authorize(dict(command)) is not True):
            raise ValueError()
        inventory = snapshot_public_json(read_inventory(dict(command)))
        if (type(inventory) is not dict or set(inventory) != {'scopeDigest', 'observedAt', 'connections'}
                or inventory['scopeDigest'] != digest(command) or type(inventory['observedAt']) is not int
                or type(inventory['connections']) is not list or len(inventory['connections']) > 100):
            raise ValueError()
        ids = set()
        for row in inventory['connections']:
            if (type(row) is not dict or set(row) != {'connectionId', 'exchangeId', 'network', 'mode'}
                    or type(row['connectionId']) is not str
                    or re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', row['connectionId']) is None
                    or row['connectionId'] in ids or type(row['exchangeId']) is not str
                    or row['exchangeId'] not in VENUES or type(row['network']) is not str
                    or re.fullmatch(r'[-A-Za-z0-9_:. ]{1,160}', row['network']) is None
                    or row['mode'] not in ('live', 'paper')):
                raise ValueError()
            ids.add(row['connectionId'])
        if authorize(dict(command)) is not True:
            raise ValueError()
        now = clock_ms()
        if type(now) is not int or not 0 <= inventory['observedAt'] <= now < 2**53 or now - inventory['observedAt'] > 5000:
            raise ValueError()
        return inventory
    except Exception:
        raise CustodyDenied('AGENT_TRADE_NATIVE_REQUEST_DENIED') from None
