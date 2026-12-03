"""I_Mortal point-of-use SOFTWARE fixture; no native executor/SQL/credentials."""
import asyncio,sys,unittest
from dataclasses import replace
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_market_catalog_capture as capture_fixture
from market_catalog_capture import MarketCatalogCaptureGate
from market_journal_receiver import CommittedJournalResult
class Tests(unittest.IsolatedAsyncioTestCase):
 def setUp(self):
  capture_fixture.Tests.setUp(self);self.effects=0;self.captured=[]
  async def execute(peer,operation,call,challenge,capture,current):
   self.assertIs(peer,self.peer);self.assertIs(operation,self.operation)
   self.assertEqual(call.operation_digest,operation.digest);self.assertEqual(capture.connection_ref,'c'*64)
   self.captured.append(current);await current();self.effects+=1
   if self.state.get('wait'):self.entered.set();await self.release.wait()
   if self.state.get('revoke'):self.state['allowed']=False
   if self.state.get('late'):self.state['tick']=101
   if self.state.get('fail'):raise RuntimeError('synthetic-private-native-detail')
   result=CommittedJournalResult(operation.digest,self.epoch,operation.reservation_id,True,1)
   return replace(result,**self.state.get('result_patch',{}))
  self.execute=execute
  self.gate=MarketCatalogCaptureGate(**self.ports,execute_native=execute)
 async def lease(self):return await self.gate.capture(self.peer,self.operation)
 async def test_positive_fixed_call_and_one_use_lease(self):
  lease=await self.lease();result=await self.gate.execute_once(lease,self.peer,self.operation)
  self.assertTrue(result.committed);self.assertEqual(self.effects,1)
  with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,self.operation)
  with self.assertRaises(ValueError):await self.captured[0]()
 async def test_operation_substitution_during_last_authorize_never_reaches_executor(self):
  import json
  calls=[];checks=0
  async def execute(peer,operation,call,challenge,capture,current):
   calls.append(call)
   return CommittedJournalResult(operation.digest,self.epoch,operation.reservation_id,True,1)
  self.gate=MarketCatalogCaptureGate(**self.ports,execute_native=execute)
  lease=await self.lease()
  async def authorize():
   nonlocal checks
   checks+=1
   if checks==2:
    packet=json.loads(self.operation.wire);packet['expires_ms']+=1
    object.__setattr__(self.operation,'expires_ms',packet['expires_ms'])
    object.__setattr__(self.operation,'wire',json.dumps(packet,sort_keys=True,separators=(',',':')).encode())
   return True
  with self.assertRaises(ValueError):
   await self.gate.execute_once(lease,self.peer,self.operation,authorize=authorize)
  self.assertEqual(calls,[])
  self.assertEqual(len(self.gate._records),0)
 async def test_missing_executor_denies_without_consuming_capture(self):
  gate=MarketCatalogCaptureGate(**self.ports);lease=await gate.capture(self.peer,self.operation)
  with self.assertRaises(ValueError):await gate.execute_once(lease,self.peer,self.operation)
  self.assertTrue(await gate.require_current(lease,self.peer,self.operation));self.assertEqual(self.effects,0)
 async def test_foreign_peer_or_clone_cannot_execute_or_retire_owner(self):
  lease=await self.lease()
  with self.assertRaises(ValueError):await self.gate.execute_once(lease,object(),self.operation)
  with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,replace(self.operation))
  self.assertTrue((await self.gate.execute_once(lease,self.peer,self.operation)).committed);self.assertEqual(self.effects,1)
 async def test_revocation_before_execution_prevents_effect(self):
  lease=await self.lease();self.state['allowed']=False
  with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,self.operation)
  self.assertEqual(self.effects,0)
 async def test_revocation_after_native_result_withholds_it_and_consumes_lease(self):
  lease=await self.lease();self.state['revoke']=True
  with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,self.operation)
  self.state['revoke']=False;self.state['allowed']=True
  with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,self.operation)
  self.assertEqual(self.effects,1)
 async def test_uncommitted_wrong_digest_epoch_reservation_or_count_denies(self):
  for patch in [dict(committed=False),dict(affected=0),dict(affected=True),dict(operation_digest='0'*64),dict(store_epoch='0'*64),dict(reservation_id='0'*32)]:
   self.setUp();lease=await self.lease();self.state['result_patch']=patch
   with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,self.operation)
   self.assertEqual(len(self.gate._records),0)
 async def test_late_result_and_native_failure_are_sanitized(self):
  for flag in ['late','fail']:
   self.setUp();lease=await self.lease();self.state[flag]=True
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_CATALOG_CAPTURE_REQUIRED$'):await self.gate.execute_once(lease,self.peer,self.operation)
   self.assertEqual(self.effects,1)
 async def test_duplicate_inflight_cannot_release_first_execution(self):
  lease=await self.lease();self.state['wait']=True;self.entered=asyncio.Event();self.release=asyncio.Event()
  first=asyncio.create_task(self.gate.execute_once(lease,self.peer,self.operation));await asyncio.wait_for(self.entered.wait(),2)
  try:
   with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,self.operation)
   self.assertIn(lease,self.gate._executing)
  finally:self.release.set()
  self.assertTrue((await first).committed);self.assertEqual(self.effects,1)
 async def test_cancellation_retires_lease_and_captured_currentness(self):
  lease=await self.lease();self.state['wait']=True;self.entered=asyncio.Event();self.release=asyncio.Event()
  task=asyncio.create_task(self.gate.execute_once(lease,self.peer,self.operation));await asyncio.wait_for(self.entered.wait(),2)
  task.cancel();await asyncio.gather(task,return_exceptions=True);await asyncio.gather(*tuple(self.gate._execution_tasks),return_exceptions=True)
  with self.assertRaises(ValueError):await self.captured[0]()
  with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,self.operation)
  self.assertEqual(len(self.gate._executing),0)
 async def test_canceled_unsettled_executions_hold_bounded_capacity(self):
  # Capacity-only fixture freezes its semantic clock. Keep its real event-loop
  # backstop independent of machine load; expiry tests retain production timers.
  from unittest.mock import patch
  native_wait=asyncio.wait
  async def capacity_wait(tasks,*,timeout=None,return_when=asyncio.ALL_COMPLETED):
   return await native_wait(tasks,timeout=10,return_when=return_when)
  with patch('market_catalog_capture.asyncio.wait',capacity_wait):
   await self._exercise_canceled_unsettled_capacity()
 async def _exercise_canceled_unsettled_capacity(self):
  from market_journal_receiver import parse_journal_operation
  import json
  ready=asyncio.Event();release=asyncio.Event();entered=0
  async def stubborn(peer,operation,call,challenge,capture,current):
   nonlocal entered
   await current();entered+=1
   if entered==16:ready.set()
   try:await release.wait()
   except asyncio.CancelledError:await release.wait()
   return CommittedJournalResult(operation.digest,self.epoch,operation.reservation_id,True,1)
  gate=MarketCatalogCaptureGate(**self.ports,execute_native=stubborn);pairs=[]
  for number in range(16):
   packet=json.loads(self.operation.wire);packet['request_id']=f'{number+1:032x}';packet['command_id']=f'{number+1:032x}'
   raw=json.dumps(packet,sort_keys=True,separators=(',',':')).encode();operation=parse_journal_operation(raw,store_epoch=self.epoch)
   pairs.append((await gate.capture(self.peer,operation),operation))
  tasks=[asyncio.create_task(gate.execute_once(lease,self.peer,operation)) for lease,operation in pairs]
  try:
   await asyncio.wait_for(ready.wait(),10)
   for task in tasks:task.cancel()
   await asyncio.gather(*tasks,return_exceptions=True)
   self.assertEqual(len(gate._execution_tasks),16)
   new_lease=await gate.capture(self.peer,self.operation)
   with self.assertRaises(ValueError):await gate.execute_once(new_lease,self.peer,self.operation)
   self.assertEqual(entered,16)
  finally:
   release.set();await asyncio.gather(*tasks,return_exceptions=True)
   await asyncio.gather(*tuple(gate._execution_tasks),return_exceptions=True)
  self.assertEqual(len(gate._executing),0)
 async def test_retirement_during_authorization_cannot_reach_native_executor(self):
  lease=await self.lease();checks=0;native_calls=0
  async def authorize():
   nonlocal checks
   checks+=1
   if checks==2:self.gate.retire(lease)
   return True
  async def native(peer,operation,call,challenge,capture,current):
   nonlocal native_calls
   native_calls+=1
   return CommittedJournalResult(operation.digest,self.epoch,operation.reservation_id,True,1)
  self.gate._execute=native
  with self.assertRaises(ValueError):await self.gate.execute_once(lease,self.peer,self.operation,authorize=authorize)
  self.assertEqual(native_calls,0)
if __name__=='__main__':unittest.main(verbosity=2)
