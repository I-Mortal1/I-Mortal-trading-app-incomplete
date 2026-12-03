"""I_Mortal shutdown fixtures; no real database/native authority or keys."""
import asyncio
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_market_catalog_capture as capture_fixture
import test_market_execution_lease as execution_fixture
import test_market_journal_backend as journal_fixture
import test_market_admission as admission_fixture
from market_catalog_capture import MarketCatalogCaptureGate


class Tests(unittest.IsolatedAsyncioTestCase):
    def events(self):
        return asyncio.Event(),asyncio.Event(),asyncio.Event()

    async def wait_ignoring_cancel(self,entered,canceled,release):
        entered.set()
        try: await release.wait()
        except asyncio.CancelledError:
            asyncio.current_task().uncancel()
            canceled.set()
            await release.wait()

    async def test_close_cancels_capture_and_withholds_late_lease(self):
        fixture=capture_fixture.Tests();fixture.setUp()
        entered,canceled,release=self.events()
        async def capture(*args):
            await self.wait_ignoring_cancel(entered,canceled,release)
            return await fixture.ports['capture_native'](*args)
        gate=MarketCatalogCaptureGate(**{**fixture.ports,'capture_native':capture})
        task=asyncio.create_task(gate.capture(fixture.peer,fixture.operation))
        try:
            await asyncio.wait_for(entered.wait(),1)
            gate.close();await asyncio.wait_for(canceled.wait(),1)
            gate.close()
            self.assertEqual(len(gate._pending),1)
        finally:
            release.set();outcome=(await asyncio.gather(task,return_exceptions=True))[0]
        self.assertIsInstance(outcome,ValueError)
        self.assertEqual(fixture.state['verifies'],0)
        self.assertEqual(len(gate._records),0)
        self.assertEqual(len(gate._pending),0)

    async def test_admission_close_does_not_recancel_uncanceling_cleanup(self):
        fixture=admission_fixture.Tests();fixture.setUp()
        entered,canceled,release=self.events()
        original=fixture.gate._resolve
        async def resolve(*args):
            await self.wait_ignoring_cancel(entered,canceled,release)
            return await original(*args)
        gate=fixture.gate;gate._resolve=resolve
        task=asyncio.create_task(gate.admit(fixture.peer,admission_fixture.wire()))
        try:
            await asyncio.wait_for(entered.wait(),1)
            gate.close();await asyncio.wait_for(canceled.wait(),1)
            gate.close()
            self.assertEqual(gate._pending,1)
        finally:
            release.set();outcome=(await asyncio.gather(task,return_exceptions=True))[0]
        self.assertIsInstance(outcome,ValueError)
        self.assertEqual(fixture.state['reserve'],0)
        self.assertEqual(gate._pending,0)

    async def test_close_cancels_consume_before_commit(self):
        fixture=journal_fixture.CommandConsumerChecks();fixture.setUp()
        entered,canceled,release=self.events()
        async def consume(*args):
            await self.wait_ignoring_cancel(entered,canceled,release)
            return await fixture.ports['consume_native'](*args)
        consumer=fixture.cls(**{**fixture.ports,'consume_native':consume})
        task=asyncio.create_task(consumer.consume_command(fixture.peer,fixture.binding,fixture.operation,fixture.authority))
        try:
            await asyncio.wait_for(entered.wait(),1)
            consumer.close();await asyncio.wait_for(canceled.wait(),1)
            consumer.close()
            self.assertEqual(len(consumer._pending),1)
        finally:
            release.set();outcome=(await asyncio.gather(task,return_exceptions=True))[0]
        self.assertIsInstance(outcome,ValueError)
        self.assertEqual(fixture.state['commits'],0)
        self.assertEqual(len(consumer._pending),0)

    async def test_close_during_commit_verification_preserves_commit(self):
        fixture=journal_fixture.CommandConsumerChecks();fixture.setUp()
        entered,canceled,release=self.events()
        async def verify(*args):
            await self.wait_ignoring_cancel(entered,canceled,release)
            return await fixture.ports['verify_native'](*args)
        consumer=fixture.cls(**{**fixture.ports,'verify_native':verify})
        task=asyncio.create_task(consumer.consume_command(fixture.peer,fixture.binding,fixture.operation,fixture.authority))
        try:
            await asyncio.wait_for(entered.wait(),1)
            self.assertEqual(fixture.state['commits'],1)
            consumer.close();await asyncio.wait_for(canceled.wait(),1)
        finally:
            release.set();outcome=(await asyncio.gather(task,return_exceptions=True))[0]
        self.assertIsInstance(outcome,ValueError)
        self.assertEqual(fixture.state['commits'],1)
        self.assertEqual(fixture.state['verifies'],0)

    async def test_close_during_execution_retains_consumed_lease(self):
        fixture=execution_fixture.Tests();fixture.setUp()
        entered,canceled,release=self.events()
        async def execute(*args):
            result=await fixture.execute(*args)
            await self.wait_ignoring_cancel(entered,canceled,release)
            return result
        gate=MarketCatalogCaptureGate(**fixture.ports,execute_native=execute)
        lease=await gate.capture(fixture.peer,fixture.operation)
        task=asyncio.create_task(gate.execute_once(lease,fixture.peer,fixture.operation))
        try:
            await asyncio.wait_for(entered.wait(),1)
            gate.close();await asyncio.wait_for(canceled.wait(),1)
            self.assertEqual(len(gate._execution_tasks),1)
            self.assertEqual(fixture.effects,1)
        finally:
            release.set();outcome=(await asyncio.gather(task,return_exceptions=True))[0]
        self.assertIsInstance(outcome,ValueError)
        self.assertEqual(fixture.effects,1)
        self.assertEqual(len(gate._records),0)
        self.assertEqual(len(gate._execution_tasks),0)
        with self.assertRaises(ValueError):await gate.execute_once(lease,fixture.peer,fixture.operation)


if __name__=='__main__':unittest.main(verbosity=2)
