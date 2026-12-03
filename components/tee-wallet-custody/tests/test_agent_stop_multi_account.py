"""Verify that a local stop denies only the retired account's concurrent request."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest

from imortal_custody.agent_grant_retirement import execute_agent_stop
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.trading_operations import OPERATIONS, ProtectedTradingOperations
from test_exchange_outbound_multi_account import FixtureAnchor


class ReachedFixtureConsumption(Exception):
    """The unrelated account cleared the retirement check."""


class AgentStopMultiAccountTests(unittest.TestCase):
    def check_overlap(self, stopped_venue, other_venue):
        venues = (stopped_venue, other_venue)
        actions = {'kraken': 'exchange.order', 'uniswap': 'wallet.swap'}
        networks = {'kraken': 'Exchange account', 'uniswap': 'Base'}
        subjects = tuple(dict(account_ref=account * 64, grant_ref='b' * 64,
                              device_ref=device * 64, session_ref=session * 64)
                         for account, device, session in (('a', 'd', '1'), ('c', 'e', '2')))
        path = Path(self.enterContext(TemporaryDirectory(prefix='agent-stop-overlap-'))) / 'stop.sqlite'
        anchor, stream = FixtureAnchor(), 'f' * 64
        AuthorizationJournal(path, stream=stream, anchor=anchor, bootstrap=True).close()
        entered = (Event(), Event())
        release = Event()
        command = dict(protocol='imortal-agent-stop-v1', requestId='request-a', accountId='account-a',
                       agentId='agent-a', ownerDeviceId='device-a', sessionId='session-a',
                       grantId='same-grant', connectionId='connection-a',
                       exchangeId=stopped_venue, network=networks[stopped_venue])
        binding = dict(subject=subjects[0], exchangeId=stopped_venue, network=networks[stopped_venue])
        disconnects = []

        def disconnect(supplied, subject, *, authorize):
            self.assertEqual(supplied, command)
            self.assertEqual(subject, subjects[0])
            self.assertTrue(authorize())
            disconnects.append(subject['account_ref'])
            return True

        def execute(index):
            subject, venue = subjects[index], venues[index]
            action = actions[venue]
            workflow = object.__new__(ProtectedTradingOperations)
            workflow.handlers = {venue: None}
            workflow.platform, workflow.channel = 'amd-sev-snp', '8' * 64
            workflow.clock, workflow.last = lambda: 1000, -1
            workflow.registry = SimpleNamespace(cex_binding_is_current=lambda *_: True)
            request = workflow.describe(venue_id=venue, action=action, subject_digest=digest(subject),
                                        intent_ref=str(index + 3) * 64, intent_digest='5' * 64,
                                        command_digest='6' * 64)
            challenge = {'request_id': str(index + 1) * 64, 'nonce': str(index + 3) * 64,
                         'issued_at': 999, 'scope': {'subject': subject, 'operation': OPERATIONS[action],
                                                    'resource_digest': digest(request),
                                                    'workload_digest': '7' * 64}}

            def attest(_, actual_binding, **kwargs):
                entered[index].set()
                if not release.wait(10):
                    raise TimeoutError('retirement fixture did not release')
                return {'platform': workflow.platform, 'binding_digest': digest(actual_binding),
                        'expires_at': 1050}

            def consume(actual, _receipt, *, resource_digest):
                self.assertEqual(actual, challenge)
                self.assertEqual(resource_digest, digest(request))
                raise ReachedFixtureConsumption()

            workflow.attestation = SimpleNamespace(verify=attest)
            workflow.authority = SimpleNamespace(
                policy='9' * 64,
                journal=SimpleNamespace(current=lambda _: {'execution_slot': workflow.slot(request)}),
                consume=consume,
            )
            journal = AuthorizationJournal(path, stream=stream, anchor=anchor)
            try:
                workflow._agent_retirement = journal
                workflow.execute(request=request, challenge=challenge, root_receipt={},
                                 vendor_token='public-fixture', channel_authorize=lambda: True)
            finally:
                journal.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            stopped, other = pool.submit(execute, 0), pool.submit(execute, 1)
            try:
                for event in entered:
                    self.assertTrue(event.wait(10), 'request did not reach synthetic attestation')
                journal = AuthorizationJournal(path, stream=stream, anchor=anchor)
                try:
                    result = execute_agent_stop(
                        journal, command, resolve_subject=lambda _: binding,
                        authorize=lambda supplied, subject: supplied == command and subject in (None, subjects[0]),
                        disconnect=disconnect, clock_ms=lambda: 1001,
                    )
                    self.assertEqual(result, {'protocol': 'imortal-agent-stop-result-v1',
                                              'commandDigest': digest(command), 'exchangeDisconnected': True})
                finally:
                    journal.close()
            finally:
                release.set()
            with self.assertRaisesRegex(CustodyDenied, '^TRADING_GRANT_RETIRED_OR_UNVERIFIED$'):
                stopped.result(10)
            with self.assertRaises(ReachedFixtureConsumption):
                other.result(10)

        self.assertEqual(disconnects, [subjects[0]['account_ref']])
        journal = AuthorizationJournal(path, stream=stream, anchor=anchor)
        try:
            for index, subject in enumerate(subjects):
                self.assertIs(journal.agent_grant_is_retired(account_ref=subject['account_ref'],
                                                             grant_ref=subject['grant_ref']), index == 0)
        finally:
            journal.close()

    def test_cex_stop_preserves_other_accounts_dex_request(self):
        self.check_overlap('kraken', 'uniswap')

    def test_dex_stop_preserves_other_accounts_cex_request(self):
        self.check_overlap('uniswap', 'kraken')
