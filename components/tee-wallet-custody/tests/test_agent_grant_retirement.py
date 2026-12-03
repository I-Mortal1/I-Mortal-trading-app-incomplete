from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from imortal_custody.common import CustodyDenied, digest
from imortal_custody.agent_grant_retirement import execute_agent_stop, revoke_trading_connection
from imortal_custody.agent_trade_native import AgentTradeNativePorts
from imortal_custody.agent_trade_performance import AgentTradeVenueLedger
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.trading_operations import ProtectedTradingOperations, OPERATIONS


class AgentGrantRetirementTests(unittest.TestCase):
    def test_stop_survives_reopen_and_applies_only_to_the_exact_account_grant(self):
        class Anchor:
            head = {'sequence': 0, 'head': GENESIS}

            def read(self, stream):
                return dict(self.head)

            def compare_and_swap(self, stream, old, new):
                if old != self.head:
                    return False
                self.head = dict(new)
                return True

        anchor = Anchor()
        scope = {'account_ref': 'a' * 64, 'grant_ref': 'b' * 64}
        with TemporaryDirectory() as folder:
            path = Path(folder).resolve() / 'retirement.sqlite'
            journal = AuthorizationJournal(path, stream='c' * 64, anchor=anchor, bootstrap=True)
            try:
                self.assertFalse(journal.agent_grant_is_retired(**scope))
                subject = dict(scope, device_ref='f' * 64, session_ref='1' * 64)
                with self.assertRaisesRegex(CustodyDenied, '^TRADING_STOP_UNCONFIRMED$'):
                    revoke_trading_connection(journal, subject=subject, clock_ms=lambda: 1000,
                                              authorize=lambda _: False)
                self.assertEqual(anchor.head['sequence'], 0)
                self.assertTrue(revoke_trading_connection(
                    journal, subject=subject, clock_ms=lambda: 1000,
                    authorize=lambda actual: actual == subject,
                ))
            finally:
                journal.close()
            journal = AuthorizationJournal(path, stream='c' * 64, anchor=anchor)
            try:
                self.assertTrue(journal.agent_grant_is_retired(**scope))
                self.assertTrue(revoke_trading_connection(
                    journal, subject=subject, clock_ms=lambda: 1001,
                    authorize=lambda actual: actual == subject,
                ))
                command = dict(protocol='imortal-agent-stop-v1', requestId='request', accountId='account',
                               agentId='agent', ownerDeviceId='device', sessionId='session',
                               grantId='grant', connectionId='12345678-1234-1234-1234-123456789abc', exchangeId='kraken',
                               network='Exchange account')
                binding = {'subject': subject, 'exchangeId': 'kraken', 'network': 'Exchange account'}

                def stop(disconnect, resolved=binding):
                    return execute_agent_stop(
                        journal, command, resolve_subject=lambda _: resolved,
                        authorize=lambda supplied, resolved: supplied == command and resolved in (None, subject),
                        disconnect=disconnect, clock_ms=lambda: 1002,
                    )
                with self.assertRaisesRegex(CustodyDenied, '^TRADING_STOP_UNCONFIRMED$'):
                    stop(lambda *_, **__: False)
                for change in ({'exchangeId': 'coinbase'}, {'network': 'Base'}):
                    with self.assertRaisesRegex(CustodyDenied, '^TRADING_STOP_UNCONFIRMED$'):
                        stop(lambda *_, **__: self.fail('mismatched binding reached disconnect'),
                             {**binding, **change})
                retained = []

                def disconnect_once(supplied, actual, *, authorize):
                    retained.append(authorize)
                    return supplied == command and actual == subject and authorize()

                self.assertEqual(stop(disconnect_once),
                                 {'protocol': 'imortal-agent-stop-result-v1', 'commandDigest': digest(command),
                                  'exchangeDisconnected': True})
                self.assertFalse(retained[0]())
                retirement_read = journal.agent_grant_is_retired
                read_count, stop_authorized = 0, True

                def expire_during_read(**actual):
                    nonlocal read_count, stop_authorized
                    retired = retirement_read(**actual)
                    read_count += 1
                    if read_count == 3:
                        stop_authorized = False
                    return retired

                with patch.object(journal, 'agent_grant_is_retired', side_effect=expire_during_read):
                    with self.assertRaisesRegex(CustodyDenied, '^TRADING_STOP_UNCONFIRMED$'):
                        execute_agent_stop(
                            journal, command, resolve_subject=lambda _: binding,
                            authorize=lambda *_: stop_authorized, clock_ms=lambda: 1002,
                            disconnect=lambda *_, **__: self.fail('expired authorization reached disconnect'),
                        )
                self.assertEqual(read_count, 3)
                self.assertTrue(retirement_read(**scope))
                query = {key: command[key] for key in
                         ('requestId', 'accountId', 'agentId', 'ownerDeviceId', 'sessionId')}
                stoppable = {'connectionId': '12345678-1234-1234-1234-123456789abc',
                             'exchangeId': 'kraken', 'network': 'Exchange account', 'mode': 'live'}
                stop_inventory = {'scopeDigest': digest(query), 'observedAt': 1002,
                                  'connections': [stoppable]}
                worker_fails = False
                disconnect_fails = False
                stop_events = []
                worker_checks = []

                def disconnect(_, __, *, authorize):
                    if worker_checks:
                        self.assertFalse(worker_checks[-1]())
                    stop_events.append('disconnect')
                    return authorize() and not disconnect_fails

                def stop_worker(_, *, authorize):
                    self.assertTrue(authorize())
                    worker_checks.append(authorize)
                    stop_events.append('worker')
                    if worker_fails:
                        raise RuntimeError('fixture shutdown failure')
                    return True

                ports = AgentTradeNativePorts(
                    journal=journal, resolve_subject=lambda _: binding,
                    authorize_stop=lambda supplied, resolved: supplied == command and resolved in (None, subject),
                    disconnect=disconnect, authorize_read=lambda supplied: supplied == query,
                    read_inventory=lambda supplied: {'scopeDigest': digest(supplied), 'allocations': [],
                                                     'revision': 'a' * 64},
                    venue_ledger=AgentTradeVenueLedger(readers={}, clock_ms=lambda: 1002,
                                                      authorize_allocation=lambda *_: False),
                    authorize_stop_inventory=lambda supplied: supplied == query,
                    read_stop_inventory=lambda _: stop_inventory,
                    resolve_stop_connection=lambda _: {key: command[key] for key in ('grantId', 'exchangeId', 'network')},
                    stop_worker=stop_worker,
                    clock_ms=lambda: 1002,
                )
                self.assertTrue(ports.invoke('revokeTradingConnection', command,
                                             channel_current=lambda: True)['exchangeDisconnected'])
                self.assertEqual(ports.invoke('readAgentTradePerformance', query, channel_current=lambda: True),
                                 {'scopeDigest': digest(query), 'rows': [], 'observedAt': 1002})
                self.assertEqual(ports.invoke('readStoppableConnections', query,
                                              channel_current=lambda: True), stop_inventory)
                recovered = {**query, 'connectionId': stoppable['connectionId']}
                lookup_channel_open = True

                def resolve_then_close(_):
                    nonlocal lookup_channel_open
                    lookup_channel_open = False
                    return {key: command[key] for key in ('grantId', 'exchangeId', 'network')}

                with patch.object(ports, '_resolve_stop_connection', side_effect=resolve_then_close):
                    with patch.object(ports, '_resolve_subject') as resolve_subject:
                        with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_NATIVE_REQUEST_DENIED$'):
                            ports.invoke('stopDiscoveredConnection', recovered,
                                         channel_current=lambda: lookup_channel_open)
                        resolve_subject.assert_not_called()
                self.assertEqual(ports.invoke('stopDiscoveredConnection', recovered,
                                              channel_current=lambda: True),
                                 {'protocol': 'imortal-discovered-agent-stop-v1',
                                  'commandDigest': digest(recovered), 'authorizationRevoked': True,
                                  'processStopped': True, 'exchangeDisconnected': True})
                worker_fails = True
                self.assertEqual(ports.invoke('stopDiscoveredConnection', recovered,
                                              channel_current=lambda: True),
                                 {'protocol': 'imortal-discovered-agent-stop-v1',
                                  'commandDigest': digest(recovered), 'authorizationRevoked': True,
                                  'processStopped': False, 'exchangeDisconnected': True})
                worker_fails = False
                disconnect_fails = True
                stop_events.clear()
                with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_NATIVE_REQUEST_DENIED$'):
                    ports.invoke('stopDiscoveredConnection', recovered, channel_current=lambda: True)
                self.assertEqual(stop_events, ['worker', 'disconnect'])
                self.assertTrue(journal.agent_grant_is_retired(**scope))
                stop_inventory['connections'] = [stoppable, stoppable]
                with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_NATIVE_REQUEST_DENIED$'):
                    ports.invoke('readStoppableConnections', query, channel_current=lambda: True)
                for method, value in (('revokeTradingConnection', command), ('readAgentTradePerformance', query)):
                    with self.assertRaises(CustodyDenied):
                        ports.invoke(method, value, channel_current=lambda: False)
                # Allow both channel checks around each ledger authorization,
                # then retire at the final native response boundary.
                checks = iter([True] * 12 + [False])
                with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_NATIVE_REQUEST_DENIED$'):
                    ports.invoke('readAgentTradePerformance', query,
                                 channel_current=lambda: next(checks))
                channel_open = True
                closed = []

                def disconnect_after_revocation(*_, authorize):
                    nonlocal channel_open
                    channel_open = False
                    if authorize():
                        closed.append(True)
                    return True

                interrupted = AgentTradeNativePorts(
                    journal=journal, resolve_subject=lambda _: binding,
                    authorize_stop=lambda *_: True, disconnect=disconnect_after_revocation,
                    authorize_read=lambda _: True, read_inventory=lambda _: self.fail('unexpected inventory read'),
                    venue_ledger=AgentTradeVenueLedger(readers={}, clock_ms=lambda: self.fail('unexpected ledger read'),
                                                      authorize_allocation=lambda *_: False),
                    authorize_stop_inventory=lambda _: False,
                    read_stop_inventory=lambda _: self.fail('unexpected stop inventory read'),
                    resolve_stop_connection=lambda _: self.fail('unexpected stop lookup'),
                    stop_worker=lambda *_args, **_kwargs: self.fail('unexpected worker stop'),
                    clock_ms=lambda: 1003,
                )
                with self.assertRaisesRegex(CustodyDenied, '^TRADING_STOP_UNCONFIRMED$'):
                    interrupted.invoke('revokeTradingConnection', command,
                                       channel_current=lambda: channel_open)
                self.assertEqual(closed, [])
                self.assertTrue(journal.agent_grant_is_retired(**scope))
                workflow = object.__new__(ProtectedTradingOperations)
                workflow.handlers = {'kraken': None, 'uniswap': None}
                workflow._agent_retirement = journal
                workflow.registry = SimpleNamespace(cex_binding_is_current=lambda *_: True)
                workflow.platform, workflow.channel = 'amd-sev-snp', 'e' * 64
                workflow.clock, workflow.last = lambda: 1000, -1
                workflow.attestation = SimpleNamespace(verify=lambda _, binding, **kwargs: {
                    'platform': workflow.platform, 'binding_digest': digest(binding), 'expires_at': 1050,
                })
                subject = dict(scope, device_ref='f' * 64, session_ref='1' * 64)
                for venue, action in (('kraken', 'exchange.order'), ('kraken', 'exchange.cancel'),
                                      ('kraken', 'exchange.status'), ('uniswap', 'wallet.prepare-swap'),
                                      ('uniswap', 'wallet.swap')):
                    request = workflow.describe(venue_id=venue, action=action, subject_digest=digest(subject),
                                                intent_ref='2' * 64, intent_digest='3' * 64, command_digest='4' * 64)
                    challenge = {'request_id': '5' * 64, 'nonce': '6' * 64, 'issued_at': 999, 'scope': {
                        'subject': subject, 'operation': OPERATIONS[action], 'resource_digest': digest(request),
                        'workload_digest': '7' * 64,
                    }}
                    workflow.authority = SimpleNamespace(
                        policy='8' * 64,
                        journal=SimpleNamespace(current=lambda _: {'execution_slot': workflow.slot(request)}),
                        consume=lambda *args, **kwargs: self.fail('retired grant reached consumption'),
                    )
                    with self.subTest(venue=venue), self.assertRaisesRegex(
                            CustodyDenied, '^TRADING_GRANT_RETIRED_OR_UNVERIFIED$'):
                        workflow.execute(request=request, challenge=challenge, root_receipt={},
                                         vendor_token='public-fixture', channel_authorize=lambda: True)
                for changed in (dict(scope, grant_ref='d' * 64), dict(scope, account_ref='d' * 64)):
                    self.assertFalse(journal.agent_grant_is_retired(**changed))
                with self.assertRaisesRegex(CustodyDenied, '^AGENT_GRANT_ALREADY_RETIRED$'):
                    journal.retire_agent_grant(**scope, current_time=lambda: 1001)
                self.assertEqual(anchor.head['sequence'], 1)
                dex_scope = dict(scope, grant_ref='d' * 64)
                subject = dict(subject, **dex_scope)
                command = dict(command, grantId='dex-grant', exchangeId='uniswap', network='Base',
                               connectionId='22345678-1234-1234-1234-123456789abc')
                binding = {'subject': subject, 'exchangeId': 'uniswap', 'network': 'Base'}
                dex_connection = {key: command[key] for key in ('connectionId', 'exchangeId', 'network')}
                stop_inventory['connections'] = [stoppable, dict(dex_connection, mode='live')]
                dex_request = dict(query, connectionId=command['connectionId'])
                stop_events.clear()
                disconnect_fails = False
                subject_channel_open = True

                def resolve_subject_then_close(_):
                    nonlocal subject_channel_open
                    subject_channel_open = False
                    return binding

                with patch.object(ports, '_resolve_subject', side_effect=resolve_subject_then_close):
                    with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_NATIVE_REQUEST_DENIED$'):
                        ports.invoke('stopDiscoveredConnection', dex_request,
                                     channel_current=lambda: subject_channel_open)
                self.assertEqual(stop_events, [])
                self.assertFalse(journal.agent_grant_is_retired(**dex_scope))
                self.assertEqual(anchor.head['sequence'], 1)
                self.assertEqual(ports.invoke('stopDiscoveredConnection', dex_request,
                                              channel_current=lambda: True),
                                 {'protocol': 'imortal-discovered-agent-stop-v1',
                                  'commandDigest': digest(dex_request), 'authorizationRevoked': True,
                                  'processStopped': True, 'exchangeDisconnected': True})
                self.assertEqual(stop_events, ['worker', 'disconnect'])
                self.assertTrue(journal.agent_grant_is_retired(**dex_scope))
                self.assertEqual(anchor.head['sequence'], 2)
            finally:
                journal.close()
