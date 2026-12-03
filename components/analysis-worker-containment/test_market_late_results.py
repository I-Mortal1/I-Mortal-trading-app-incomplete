"""I_Mortal adversarial software lifetimes; no native identity/store/network."""
import asyncio,json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_market_journal_receiver as receiver_fixture
import test_market_journal_channel as channel_fixture
import test_market_dispatch as dispatch_fixture
import test_market_registry_transport as registry_fixture
from market_journal_receiver import MarketJournalReceiver
from market_journal_channel import MarketJournalChannel
from market_dispatch import MarketDispatcher

def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
class Tests(unittest.IsolatedAsyncioTestCase):
 def late(self,original):
  entered,release=asyncio.Event(),asyncio.Event()
  async def callback(*args):
   result=await original(*args);entered.set()
   try:await release.wait()
   except asyncio.CancelledError:
    asyncio.current_task().uncancel();await release.wait()
   return result
  return callback,entered,release
 async def cancel_and_drain(self,task,entered,release,pending):
  try:
   await asyncio.wait_for(entered.wait(),2);task.cancel();release.set()
   result=(await asyncio.gather(task,return_exceptions=True))[0]
   await asyncio.gather(*tuple(pending()),return_exceptions=True)
   self.assertIsInstance(result,asyncio.CancelledError)
  finally:
   release.set()
   if not task.done():task.cancel()
   await asyncio.gather(task,return_exceptions=True)
   await asyncio.gather(*tuple(pending()),return_exceptions=True)
 async def receiver_phase(self,phase):
  f=receiver_fixture.Tests('test_replayed_command_cannot_execute_twice');f.setUp()
  callback,entered,release=self.late(f.ports[phase]);ports={**f.ports,phase:callback};receiver=MarketJournalReceiver(**ports)
  task=asyncio.create_task(receiver.exchange_once(f.peer,encode(f.packet)))
  await self.cancel_and_drain(task,entered,release,lambda:receiver._pending)
  self.assertEqual(f.state['backend'],1 if phase=='reserve_committed' else 0)
  self.assertEqual(len(f.nonces),1 if phase in ('consume_command','reserve_committed') else 0)
  self.assertEqual(len(receiver._inflight),0)
 async def test_receiver_late_authentication_cannot_consume_or_execute(self):await self.receiver_phase('authenticate')
 async def test_receiver_late_currentness_cannot_consume_or_execute(self):await self.receiver_phase('current')
 async def test_receiver_late_nonce_consumption_cannot_execute(self):await self.receiver_phase('consume_command')
 async def test_receiver_late_commit_cannot_acknowledge(self):await self.receiver_phase('reserve_committed')
 async def channel_phase(self,phase):
  f=channel_fixture.Tests('test_positive_reservation_then_exact_terminal_outcome');f.setUp()
  callback,entered,release=self.late(f.ports[phase]);channel=MarketJournalChannel(**{**f.ports,phase:callback})
  task=asyncio.create_task(channel.reserve(f.peer,f.grant))
  await self.cancel_and_drain(task,entered,release,lambda:channel._pending)
  self.assertEqual(f.state['calls'],1 if phase=='exchange_once' else 0)
 async def test_channel_late_authority_cannot_reach_journal(self):await self.channel_phase('current')
 async def test_channel_late_ack_cannot_issue_receipt(self):await self.channel_phase('exchange_once')
 async def dispatcher_phase(self,phase):
  f=dispatch_fixture.Tests('test_positive_first_and_snapshot_bound_continuation');state,wire,ports=f.fixture()
  callback,entered,release=self.late(ports[phase]);broker=MarketDispatcher(**{**ports,phase:callback})
  task=asyncio.create_task(broker.dispatch(f.peer,wire))
  await self.cancel_and_drain(task,entered,release,lambda:broker._tasks)
  self.assertEqual(state['fetch'],1 if phase=='fetch_page' else 0)
 async def test_dispatcher_late_admission_cannot_fetch(self):await self.dispatcher_phase('admit')
 async def test_dispatcher_late_fetch_cannot_publish(self):await self.dispatcher_phase('fetch_page')
 async def registry_phase(self,phase):
  f=registry_fixture.Tests('test_complete_two_pages_never_return_provider_cursor');f.setUp()
  adapter=f.dispatch._fetch.__self__;original=getattr(adapter,phase)
  callback,entered,release=self.late(original);setattr(adapter,phase,callback)
  request=registry_fixture.request(1);task=asyncio.create_task(f.dispatch.dispatch(f.peer,request))
  await self.cancel_and_drain(task,entered,release,lambda:f.dispatch._tasks)
  self.assertEqual(len(f.registry._records),0);self.assertEqual(len(f.registry._tokens),0)
  self.assertEqual(f.state['fetches'],1 if phase=='_transport' else 0)
 async def test_registry_late_scope_cannot_fetch_or_issue_reference(self):await self.registry_phase('_scope')
 async def test_registry_late_transport_cannot_issue_reference(self):await self.registry_phase('_transport')
if __name__=='__main__':unittest.main(verbosity=2)
