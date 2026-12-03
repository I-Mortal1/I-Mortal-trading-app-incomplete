"""I_Mortal public-data shutdown regression; no native admission claim."""
import asyncio
import unittest

import test_market_admission as fixtures


class CloseTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fixture = fixtures.Tests()
        self.fixture.setUp()
        self.gate = self.fixture.gate

    async def test_close_cancels_resolver_and_never_reserves(self):
        entered, canceled = asyncio.Event(), asyncio.Event()

        async def resolve(*args):
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                canceled.set()

        self.gate._resolve = resolve
        caller = asyncio.create_task(self.gate.admit(self.fixture.peer, fixtures.wire()))
        await asyncio.wait_for(entered.wait(), 1)
        self.gate.close()
        await asyncio.wait_for(canceled.wait(), 1)
        result = (await asyncio.gather(caller, return_exceptions=True))[0]
        self.assertIsInstance(result, asyncio.CancelledError)
        self.assertEqual(self.fixture.state['reserve'], 0)
        self.assertEqual(self.gate._pending, 0)

    async def test_close_retains_unsettled_slot_and_denies_late_success(self):
        entered, canceled, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        original = self.gate._resolve

        async def resolve(*args):
            entered.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                canceled.set()
                await release.wait()
            return await original(*args)

        self.gate._resolve = resolve
        caller = asyncio.create_task(self.gate.admit(self.fixture.peer, fixtures.wire()))
        try:
            await asyncio.wait_for(entered.wait(), 1)
            self.gate.close()
            await asyncio.wait_for(canceled.wait(), 1)
            self.gate.close()  # Repeated shutdown must not cancel cleanup twice.
            self.assertEqual(self.gate._pending, 1)
            with self.assertRaises(ValueError):
                await self.gate.admit(self.fixture.peer, fixtures.wire(2))
        finally:
            release.set()
            result = (await asyncio.gather(caller, return_exceptions=True))[0]
        self.assertIsInstance(result, ValueError)
        self.assertEqual(self.fixture.state['reserve'], 0)
        self.assertEqual(self.gate._pending, 0)
        self.assertEqual(self.gate._records, {})

    async def test_close_cancels_currentness_without_unburning_request(self):
        grant = await self.gate.admit(self.fixture.peer, fixtures.wire())
        entered = asyncio.Event()

        async def current(*args):
            entered.set()
            await asyncio.Event().wait()

        self.gate._native_current = current
        caller = asyncio.create_task(self.gate.current(self.fixture.peer, grant))
        await asyncio.wait_for(entered.wait(), 1)
        self.gate.close()
        result = (await asyncio.gather(caller, return_exceptions=True))[0]
        self.assertIsInstance(result, asyncio.CancelledError)
        self.assertEqual(len(self.fixture.journal), 1)
        self.assertEqual(self.gate._records, {})


if __name__ == '__main__':
    unittest.main(verbosity=2)
