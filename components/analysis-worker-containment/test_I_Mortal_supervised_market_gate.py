"""I_Mortal composition fixtures; native ports and durability are simulated."""
import asyncio
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_I_Mortal_pipe_binding as fixtures
from market_admission import MarketReservationReceipt
from market_dispatch import MarketAdmission
from supervisor_market_gate import SupervisedMarketGate


def wire(number=1):
    return json.dumps(dict(protocol='imortal-public-market-request-v1',
        request_id=f'{number:032x}', operation='market-page', catalog_id='catalog-a',
        page_token=''), separators=(',', ':')).encode()


class Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # I_Mortal: register fixture cleanup on the running async test. A
        # manually constructed IsolatedAsyncioTestCase has no asyncio runner;
        # its doCleanups can fail internally and leave process-wide OS mocks.
        fixtures.Tests.setUp(self)
        # Standalone binding tests use a fixed 900ms clock; this composition
        # issues receipts on the real gate wall clock. Keep both on that clock.
        self.stack.enter_context(patch.object(fixtures.module, 'time', time))
        self.fixture = self
        self.binding = fixtures.Tests.binding(self)
        self.counts = dict(resolve=0, reserve=0)
        self.journal = set()

        async def resolve(peer, raw):
            self.counts['resolve'] += 1
            request = json.loads(raw)
            return MarketAdmission('account-a', request['catalog_id'], request['request_id'],
                hashlib.sha256(raw).hexdigest(), time.time_ns()//1000000+4000, None, 'epoch-a')

        async def reserve(peer, grant):
            self.counts['reserve'] += 1
            key = (grant.account_id, grant.request_id)
            if key in self.journal: raise ValueError('fixture duplicate')
            self.journal.add(key)
            return MarketReservationReceipt(grant.account_id, grant.epoch_id, grant.catalog_id,
                grant.request_id, grant.request_sha256, grant.expires_ms, 'b'*32)
        self.resolve, self.reserve = resolve, reserve

    def gate(self, **ports):
        gate = SupervisedMarketGate(binding=self.binding, resolve=ports.get('resolve', self.resolve),
            reserve=ports.get('reserve', self.reserve))
        self.addCleanup(gate.close)
        return gate

    async def test_exact_owned_admission_and_currentness(self):
        gate = self.gate()
        grant = await gate.admit(self.binding, wire())
        self.assertTrue(await gate.current(self.binding, grant))
        self.assertEqual(self.counts, dict(resolve=1, reserve=1))

    async def test_idle_poll_never_resolves_reserves_or_reopens_after_drift(self):
        gate=self.gate()
        self.assertTrue(gate.poll_local())
        self.assertEqual(self.counts,dict(resolve=0,reserve=0))
        before=self.fixture.rows[8].st_ino
        self.fixture.rows[8].st_ino=88
        self.assertFalse(gate.poll_local())
        self.assertTrue(gate._closed)
        self.fixture.rows[8].st_ino=before
        self.assertFalse(gate.poll_local())
        with self.assertRaises(ValueError):await gate.admit(self.binding,wire())
        self.assertEqual(self.counts,dict(resolve=0,reserve=0))

    async def test_watchdog_tick_retires_idle_pipe_drift(self):
        gate=self.gate()
        self.assertIsNotNone(gate._watchdog_handle)
        self.fixture.rows[8].st_ino=88
        gate._watchdog_tick()
        self.assertTrue(gate._closed)
        self.assertIsNone(gate._watchdog_handle)
        self.assertEqual(self.counts,dict(resolve=0,reserve=0))

    async def test_watchdog_delay_retires_without_rearming(self):
        gate=self.gate()
        gate._watchdog_last=gate._watchdog_loop.time()-1
        gate._watchdog_tick()
        self.assertTrue(gate._closed)
        gate._watchdog_tick()
        self.assertIsNone(gate._watchdog_handle)

    async def test_deadline_crossing_during_binding_check_retires(self):
        gate=self.gate();before=gate._watchdog_loop.time()
        with patch.object(gate._watchdog_loop,'time',side_effect=[before,before+1]):
            self.assertFalse(gate.poll_local())
        self.assertTrue(gate._closed)
        self.assertFalse(gate.poll_local())
        self.assertEqual(self.counts,dict(resolve=0,reserve=0))

    async def test_clock_rollback_during_binding_check_retires(self):
        gate=self.gate();before=gate._watchdog_loop.time()
        with patch.object(gate._watchdog_loop,'time',side_effect=[before,before-1]):
            self.assertFalse(gate.poll_local())
        self.assertTrue(gate._closed)
        self.assertIsNone(gate._watchdog_handle)

    async def test_overdue_watchdog_denies_before_resolution_even_before_tick(self):
        gate=self.gate()
        gate._watchdog_last=gate._watchdog_loop.time()-1
        with self.assertRaises(ValueError):await gate.admit(self.binding,wire())
        self.assertTrue(gate._closed)
        self.assertEqual(self.counts,dict(resolve=0,reserve=0))

    async def test_overdue_during_resolution_never_reserves(self):
        async def resolve(*args):
            grant=await self.resolve(*args)
            gate._watchdog_last=gate._watchdog_loop.time()-1
            return grant
        gate=self.gate(resolve=resolve)
        with self.assertRaises(ValueError):await gate.admit(self.binding,wire())
        self.assertEqual(self.counts,dict(resolve=1,reserve=0))
        self.assertTrue(gate._closed)

    async def test_overdue_after_reservation_keeps_burned_record(self):
        async def reserve(*args):
            receipt=await self.reserve(*args)
            gate._watchdog_last=gate._watchdog_loop.time()-1
            return receipt
        gate=self.gate(reserve=reserve)
        with self.assertRaises(ValueError):await gate.admit(self.binding,wire())
        self.assertEqual(len(self.journal),1)
        self.assertTrue(gate._closed)

    async def test_currentness_denies_overdue_watchdog_before_tick(self):
        gate=self.gate();grant=await gate.admit(self.binding,wire())
        gate._watchdog_last=gate._watchdog_loop.time()-1
        with self.assertRaises(ValueError):await gate.current(self.binding,grant)
        self.assertTrue(gate._closed)

    async def test_watchdog_success_rearms_and_close_cancels(self):
        gate=self.gate()
        original=gate._watchdog_handle
        gate._watchdog_tick()
        self.assertTrue(original.cancelled())
        self.assertFalse(gate._closed)
        handle=gate._watchdog_handle
        self.assertIsNotNone(handle)
        gate.close()
        self.assertTrue(handle.cancelled())
        self.assertIsNone(gate._watchdog_handle)

    async def test_poll_retirement_cancels_waiting_resolution_without_reservation(self):
        entered,canceled,release=asyncio.Event(),asyncio.Event(),asyncio.Event()
        async def resolve(*args):
            entered.set()
            try:await release.wait()
            except asyncio.CancelledError:
                asyncio.current_task().uncancel();canceled.set();await release.wait()
            return await self.resolve(*args)
        gate=self.gate(resolve=resolve)
        pending=asyncio.create_task(gate.admit(self.binding,wire()))
        try:
            await asyncio.wait_for(entered.wait(),1)
            self.fixture.rows[8].st_ino=88
            self.assertFalse(gate.poll_local())
            await asyncio.wait_for(canceled.wait(),1)
            self.assertEqual(gate._gate._pending,1)
        finally:
            release.set()
            outcome=(await asyncio.gather(pending,return_exceptions=True))[0]
        self.assertIsInstance(outcome,ValueError)
        self.assertEqual(self.counts['reserve'],0)
        self.assertEqual(gate._gate._pending,0)

    async def test_foreign_peer_and_cloned_grant_preserve_owner(self):
        gate = self.gate()
        with self.assertRaises(ValueError): await gate.admit(object(), wire())
        self.assertEqual(self.counts['resolve'], 0)
        grant = await gate.admit(self.binding, wire())
        with self.assertRaises(ValueError): await gate.current(object(), grant)
        with self.assertRaises(ValueError): await gate.current(self.binding, replace(grant))
        self.assertTrue(await gate.current(self.binding, grant))

    async def test_pipe_drift_during_resolve_never_reserves(self):
        async def resolve(*args):
            grant = await self.resolve(*args)
            self.fixture.rows[8].st_ino = 88
            return grant
        gate = self.gate(resolve=resolve)
        with self.assertRaises(ValueError): await gate.admit(self.binding, wire())
        self.assertEqual(self.counts['reserve'], 0)
        self.assertTrue(gate._closed)

    async def test_close_during_uncanceling_resolution_never_reserves(self):
        entered, canceled, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        async def resolve(*args):
            entered.set()
            try: await release.wait()
            except asyncio.CancelledError:
                asyncio.current_task().uncancel()
                canceled.set()
                await release.wait()
            return await self.resolve(*args)
        gate = self.gate(resolve=resolve)
        task = asyncio.create_task(gate.admit(self.binding, wire()))
        try:
            await asyncio.wait_for(entered.wait(), 1)
            gate.close()
            await asyncio.wait_for(canceled.wait(), 1)
            self.assertEqual(gate._gate._pending, 1)
        finally:
            release.set()
            result = (await asyncio.gather(task, return_exceptions=True))[0]
        self.assertIsInstance(result, ValueError)
        self.assertEqual(self.counts['reserve'], 0)
        self.assertEqual(gate._gate._pending, 0)

    async def test_post_commit_revocation_keeps_reservation_burned(self):
        async def reserve(*args):
            receipt = await self.reserve(*args)
            self.fixture.live.return_value = False
            return receipt
        gate = self.gate(reserve=reserve)
        with self.assertRaises(ValueError): await gate.admit(self.binding, wire())
        self.assertEqual(len(self.journal), 1)
        with self.assertRaises(ValueError): await gate.admit(self.binding, wire())
        self.assertEqual(self.counts['reserve'], 1)

    async def test_owned_request_cancellation_closes_both_layers(self):
        entered = asyncio.Event()
        async def resolve(*args):
            entered.set()
            await asyncio.Event().wait()
        gate = self.gate(resolve=resolve)
        task = asyncio.create_task(gate.admit(self.binding, wire()))
        await asyncio.wait_for(entered.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.assertTrue(gate._closed)
        self.assertTrue(gate._gate._closed)
        self.assertTrue(self.binding._closed)

    async def test_currentness_retirement_cancels_pending_resolver(self):
        entered, canceled, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        async def resolve(peer, raw):
            if json.loads(raw)['request_id'] == f'{2:032x}':
                entered.set()
                try: await release.wait()
                except asyncio.CancelledError:
                    asyncio.current_task().uncancel()
                    canceled.set()
                    await release.wait()
            return await self.resolve(peer, raw)
        gate = self.gate(resolve=resolve)
        grant = await gate.admit(self.binding, wire())
        pending = asyncio.create_task(gate.admit(self.binding, wire(2)))
        try:
            await asyncio.wait_for(entered.wait(), 1)
            self.fixture.live.return_value = False
            with self.assertRaises(ValueError): await gate.current(self.binding, grant)
            await asyncio.wait_for(canceled.wait(), 1)
            self.assertTrue(gate._closed)
            self.assertEqual(gate._gate._pending, 1)
        finally:
            release.set()
            outcome = (await asyncio.gather(pending, return_exceptions=True))[0]
        self.assertIsInstance(outcome, ValueError)
        self.assertEqual(self.counts['reserve'], 1)
        self.assertEqual(len(self.journal), 1)


if __name__ == '__main__': unittest.main(verbosity=2)
