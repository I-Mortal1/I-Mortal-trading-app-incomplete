import unittest

from imortal_custody.agent_trade_performance import AgentTradeVenueLedger, read_agent_trade_performance
from imortal_custody.common import CustodyDenied, digest


class AgentTradePerformanceTests(unittest.TestCase):
    def test_complete_fresh_ledger_is_required(self):
        command = dict(requestId='request', accountId='account', agentId='agent',
                       ownerDeviceId='device', sessionId='session')
        rows = [dict(allocationRef=ref * 64, exchangeId=venue, bindingRef=binding_ref * 64, currency='USD', principalMinor='500',
                     pnlMinor=pnl, observedAt=40000) for ref, pnl, venue, binding_ref in (('a', '-10', 'kraken', '1'), ('b', '15', 'uniswap', '2'))]
        inventory = dict(scopeDigest=digest(command), revision='c' * 64,
                         allocations=[{key: row[key] for key in ('allocationRef', 'exchangeId', 'bindingRef')} for row in rows])
        ledger = dict(scopeDigest=digest(command), revision='c' * 64, rows=rows)
        empty = dict(ledger, rows=[], observedAt=40000)
        empty_inventory = dict(inventory, allocations=[])

        def read(value, *, roster=inventory, authorize=lambda _: True):
            read_inventory = roster if callable(roster) else lambda _: roster
            return read_agent_trade_performance(
                command, authorize=authorize, read_inventory=read_inventory,
                read_ledger=lambda _command, _inventory: value, clock_ms=lambda: 50000,
            )

        self.assertEqual(read(ledger), {'scopeDigest': digest(command),
                                       'rows': [{k: v for k, v in row.items() if k not in ('exchangeId', 'bindingRef')} for row in rows]})
        self.assertEqual(read(empty, roster=empty_inventory),
                         {'scopeDigest': digest(command), 'rows': [], 'observedAt': 40000})
        with self.assertRaises(CustodyDenied):
            read(dict(empty, observedAt=1), roster=empty_inventory)
        for invalid in (empty, dict(ledger, rows=rows[:1]), dict(ledger, rows=[rows[0], rows[0]]),
                        dict(ledger, scopeDigest=digest(dict(command, accountId='other'))),
                        dict(ledger, revision='d' * 64),
                        dict(ledger, rows=[rows[0], dict(rows[1], exchangeId='kraken')]),
                        dict(ledger, rows=[dict(rows[0], bindingRef='3' * 64), rows[1]]),
                        dict(ledger, rows=[rows[0], dict(rows[1], currency='EUR')]),
                        dict(ledger, rows=[rows[0], dict(rows[1], observedAt=1)])):
            with self.subTest(invalid=invalid), self.assertRaises(CustodyDenied):
                read(invalid)
        with self.assertRaises(CustodyDenied):
            read(ledger, authorize=lambda _: False)
        rosters = iter([inventory, dict(inventory, revision='d' * 64)])
        with self.assertRaises(CustodyDenied):
            read(ledger, roster=lambda _: next(rosters))

        def reader(venue):
            def read_venue(scope, revision, allocations, *, authorize):
                self.assertTrue(authorize())
                self.assertEqual(scope, command)
                self.assertEqual(revision, inventory['revision'])
                self.assertTrue(all(row['exchangeId'] == venue for row in allocations))
                return [row for row in rows if row['exchangeId'] == venue]
            return read_venue

        readers = {venue: reader(venue) for venue in ('kraken', 'uniswap')}
        coordinator = AgentTradeVenueLedger(readers=readers, clock_ms=lambda: 50000,
                                             authorize_allocation=lambda *_: True)
        self.assertEqual(coordinator.read(command, inventory, authorize=lambda _: True), ledger)
        read_calls = []
        incomplete = AgentTradeVenueLedger(
            readers={'kraken': lambda *args, **kwargs: read_calls.append('kraken') or [rows[0]]},
            clock_ms=lambda: 50000, authorize_allocation=lambda *_: True,
        )
        with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_PERFORMANCE_UNAVAILABLE$'):
            read_agent_trade_performance(
                command, authorize=lambda _: True, read_inventory=lambda _: inventory,
                read_ledger=lambda scope, roster: incomplete.read(scope, roster, authorize=lambda _: True),
                clock_ms=lambda: 50000,
            )
        self.assertEqual(read_calls, [])
        for venues in (('kraken',), ('uniswap',), ('kraken', 'coinbase'),
                       ('uniswap', 'aerodrome'), ('kraken', 'uniswap')):
            with self.subTest(venues=venues):
                expected_rows = [dict(rows[index], exchangeId=venue)
                                 for index, venue in enumerate(venues)]
                roster = dict(inventory, allocations=[
                    {key: row[key] for key in ('allocationRef', 'exchangeId', 'bindingRef')}
                    for row in expected_rows
                ])
                selected = AgentTradeVenueLedger(
                    readers={row['exchangeId']: lambda *args, row=row, **kwargs: [row]
                             for row in expected_rows},
                    clock_ms=lambda: 50000, authorize_allocation=lambda *_: True,
                )
                result = read_agent_trade_performance(
                    command, authorize=lambda _: True, read_inventory=lambda _: roster,
                    read_ledger=lambda scope, items: selected.read(scope, items, authorize=lambda _: True),
                    clock_ms=lambda: 50000,
                )
                self.assertEqual(result['rows'], [
                    {key: value for key, value in row.items() if key not in ('exchangeId', 'bindingRef')}
                    for row in expected_rows
                ])
        for now, passes in ((39999, False), (70000, True), (70001, False)):
            with self.subTest(now=now):
                timed = AgentTradeVenueLedger(
                    readers=readers, clock_ms=lambda: now, authorize_allocation=lambda *_: True,
                )
                if passes:
                    self.assertEqual(timed.read(command, inventory, authorize=lambda _: True), ledger)
                else:
                    with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_PERFORMANCE_UNAVAILABLE$'):
                        timed.read(command, inventory, authorize=lambda _: True)
        callbacks = []
        checked = AgentTradeVenueLedger(
            readers={'kraken': lambda *args, **kwargs: callbacks.append('reader')},
            clock_ms=lambda: 50000, authorize_allocation=lambda *_: callbacks.append('allocation'),
        )
        allocations = inventory['allocations']
        for malformed in (
            dict(inventory, revision='0' * 64),
            dict(inventory, allocations=[allocations[0], allocations[0]]),
            dict(inventory, allocations=[dict(allocations[0], bindingRef='0' * 64)]),
        ):
            with self.subTest(inventory=malformed), self.assertRaisesRegex(
                CustodyDenied, '^AGENT_TRADE_PERFORMANCE_UNAVAILABLE$',
            ):
                checked.read(command, malformed, authorize=lambda _: callbacks.append('authorize') or True)
        self.assertEqual(callbacks, [])
        missing_session = {key: value for key, value in command.items() if key != 'sessionId'}
        for malformed in (missing_session, dict(command, agentId=''), dict(command, extra='fixture')):
            with self.subTest(command=malformed), self.assertRaisesRegex(
                CustodyDenied, '^AGENT_TRADE_PERFORMANCE_UNAVAILABLE$',
            ):
                checked.read(malformed, dict(inventory, scopeDigest=digest(malformed)),
                             authorize=lambda _: callbacks.append('authorize') or True)
        self.assertEqual(callbacks, [])
        kraken_current = True

        def second_venue(*args, **kwargs):
            nonlocal kraken_current
            result = readers['uniswap'](*args, **kwargs)
            kraken_current = False
            return result

        revoked = AgentTradeVenueLedger(
            readers={**readers, 'uniswap': second_venue}, clock_ms=lambda: 50000,
            authorize_allocation=lambda _, __, allocation:
            allocation['exchangeId'] != 'kraken' or kraken_current,
        )
        with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_PERFORMANCE_UNAVAILABLE$'):
            revoked.read(command, inventory, authorize=lambda _: True)
        self.assertFalse(kraken_current)
        clock_calls = []
        empty = AgentTradeVenueLedger(
            readers={}, clock_ms=lambda: clock_calls.append('clock') or 50000,
            authorize_allocation=lambda *_: self.fail('empty ledger authorized an allocation'),
        )
        with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_PERFORMANCE_UNAVAILABLE$'):
            empty.read(command, empty_inventory, authorize=lambda _: False)
        self.assertEqual(clock_calls, [])
        grants = iter((True, False))
        with self.assertRaisesRegex(CustodyDenied, '^AGENT_TRADE_PERFORMANCE_UNAVAILABLE$'):
            empty.read(command, empty_inventory, authorize=lambda _: next(grants))
        self.assertEqual(clock_calls, ['clock'])
        self.assertEqual(empty.read(command, empty_inventory, authorize=lambda _: True),
                         {'scopeDigest': digest(command), 'revision': inventory['revision'],
                          'rows': [], 'observedAt': 50000})
        for broken in ({'kraken': readers['kraken']},
                       {**readers, 'uniswap': lambda *_args, **_kwargs: [rows[0]]},
                       {**readers, 'uniswap': lambda *_args, **_kwargs: [dict(rows[1], currency='EUR')]},
                       {**readers, 'uniswap': lambda *_args, **_kwargs: [dict(rows[1], extra='fixture')]},
                       {**readers, 'uniswap': lambda *_args, **_kwargs: [dict(rows[1], pnlMinor='fixture')]}):
            coordinator = AgentTradeVenueLedger(readers=broken, clock_ms=lambda: 50000,
                                                 authorize_allocation=lambda *_: True)
            with self.assertRaises(CustodyDenied):
                coordinator.read(command, inventory, authorize=lambda _: True)

        active = True

        def revoke_during_read(*_args, authorize):
            nonlocal active
            self.assertTrue(authorize())
            active = False
            self.assertFalse(authorize())
            return [rows[0]]

        coordinator = AgentTradeVenueLedger(readers={
            'kraken': revoke_during_read,
            'uniswap': lambda *_args, **_kwargs: self.fail('second venue reached after revocation'),
        }, clock_ms=lambda: 50000, authorize_allocation=lambda *_: True)
        with self.assertRaises(CustodyDenied):
            coordinator.read(command, inventory, authorize=lambda _: active)

        coordinator = AgentTradeVenueLedger(
            readers={venue: lambda *_args, **_kwargs: self.fail('revoked binding reached reader')
                     for venue in readers},
            clock_ms=lambda: 50000, authorize_allocation=lambda *_: False,
        )
        with self.assertRaises(CustodyDenied):
            coordinator.read(command, inventory, authorize=lambda _: True)
