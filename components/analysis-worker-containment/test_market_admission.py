"""I_Mortal native-port SOFTWARE fixtures; shared set is NOT durable storage."""
import asyncio,hashlib,json,sys,unittest
from dataclasses import replace
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_admission import MarketAdmissionGate,MarketReservationReceipt
from market_dispatch import MarketAdmission,MarketDispatcher

def wire(number=1):return json.dumps(dict(protocol='imortal-public-market-request-v1',request_id=f'{number:032x}',operation='market-page',catalog_id='uniswap-base',page_token=''),separators=(',',':')).encode()
class Tests(unittest.IsolatedAsyncioTestCase):
 def setUp(self):
  self.peer=object();self.journal=set();self.state=dict(account='account-a',epoch='epoch-a',allowed=True,resolve=0,reserve=0,fetch=0,wall=100000,tick=100)
  async def resolve(peer,raw):
   self.state['resolve']+=1
   if peer is not self.peer:raise ValueError('synthetic-native-detail')
   r=json.loads(raw);return MarketAdmission(self.state['account'],r['catalog_id'],r['request_id'],hashlib.sha256(raw).hexdigest(),104000,None,self.state['epoch'])
  async def current(peer,grant):return peer is self.peer and self.state['allowed'] and grant.epoch_id==self.state['epoch']
  async def reserve(peer,grant):
   self.state['reserve']+=1;key=(grant.account_id,grant.request_id)
   if key in self.journal:raise ValueError('synthetic-duplicate-detail')
   self.journal.add(key)
   if self.state.get('uncertain'):raise RuntimeError('synthetic-native-storage-detail')
   receipt=MarketReservationReceipt(grant.account_id,grant.epoch_id,grant.catalog_id,grant.request_id,grant.request_sha256,grant.expires_ms,'b'*32)
   if self.state.get('wrong_receipt'):receipt=replace(receipt,epoch_id='wrong')
   if self.state.get('revoke_in_reserve'):self.state['allowed']=False
   if self.state.get('late'):self.state['tick']=105
   return receipt
  self.ports=dict(resolve=resolve,current=current,reserve=reserve,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
  self.gate=MarketAdmissionGate(**self.ports)
 async def test_positive_dispatch_and_duplicate_first_page_denial(self):
  async def fetch(grant,raw,check):
   self.state['fetch']+=1;await check();r=json.loads(raw)
   return json.dumps(dict(protocol='imortal-public-market-response-v1',request_id=r['request_id'],catalog_id=r['catalog_id'],snapshot_id='snapshot-a',status='available',markets=[],next_page_token=''),separators=(',',':')).encode()
  broker=MarketDispatcher(admit=self.gate.admit,current=self.gate.current,fetch_page=fetch,wall_ms=self.ports['wall_ms'],monotonic=self.ports['monotonic'])
  await broker.dispatch(self.peer,wire())
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await broker.dispatch(self.peer,wire())
  self.assertEqual(self.state['fetch'],1)
 async def test_recreated_gate_cannot_bypass_native_reservation(self):
  await self.gate.admit(self.peer,wire());other=MarketAdmissionGate(**self.ports)
  with self.assertRaises(ValueError):await other.admit(self.peer,wire())
 async def test_epoch_change_cannot_reset_account_request_uniqueness(self):
  await self.gate.admit(self.peer,wire());self.state['epoch']='epoch-b'
  with self.assertRaises(ValueError):await self.gate.admit(self.peer,wire())
 async def test_independent_account_request_scope_remains_usable(self):
  await self.gate.admit(self.peer,wire());self.state['account']='account-b'
  self.assertEqual((await self.gate.admit(self.peer,wire())).account_id,'account-b')
 async def test_malformed_wire_does_not_authenticate_or_reserve(self):
  with self.assertRaises(ValueError):await self.gate.admit(self.peer,b'{}')
  self.assertEqual(self.state['resolve'],0);self.assertEqual(self.state['reserve'],0)
 async def test_missing_currentness_denies_before_reservation(self):
  self.state['allowed']=False
  with self.assertRaises(ValueError):await self.gate.admit(self.peer,wire())
  self.assertEqual(self.state['reserve'],0)
 async def test_wrong_receipt_and_post_reserve_revocation_remain_burned(self):
  for flag in ['wrong_receipt','revoke_in_reserve','uncertain']:
   self.setUp();self.state[flag]=True
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await self.gate.admit(self.peer,wire())
   self.state[flag]=False;self.state['allowed']=True
   with self.assertRaises(ValueError):await self.gate.admit(self.peer,wire())
   self.assertEqual(len(self.gate._records),0)
 async def test_clone_or_foreign_peer_cannot_use_or_evict_owner_row(self):
  grant=await self.gate.admit(self.peer,wire())
  with self.assertRaises(ValueError):await self.gate.current(object(),grant)
  with self.assertRaises(ValueError):await self.gate.current(self.peer,replace(grant))
  self.assertTrue(await self.gate.current(self.peer,grant))
 async def test_elapsed_expiry_after_reservation_cannot_publish(self):
  self.state['late']=True
  with self.assertRaises(ValueError):await self.gate.admit(self.peer,wire())
  self.assertEqual(len(self.gate._records),0);self.assertEqual(len(self.journal),1)
 async def test_revocation_retires_current_row(self):
  grant=await self.gate.admit(self.peer,wire());self.state['allowed']=False
  with self.assertRaises(ValueError):await self.gate.current(self.peer,grant)
  self.state['allowed']=True
  with self.assertRaises(ValueError):await self.gate.current(self.peer,grant)
 async def test_required_ports_have_no_sync_or_missing_fallback(self):
  with self.assertRaises(TypeError):MarketAdmissionGate()
  bad={**self.ports,'reserve':lambda *args:True}
  with self.assertRaises(ValueError):MarketAdmissionGate(**bad)
 async def test_capacity_and_close_deny_without_new_native_lookup(self):
  for number in range(32):await self.gate.admit(self.peer,wire(number))
  before=self.state['resolve']
  with self.assertRaises(ValueError):await self.gate.admit(self.peer,wire(33))
  self.assertEqual(self.state['resolve'],before);self.gate.close()
  with self.assertRaises(ValueError):await self.gate.admit(self.peer,wire(34))
 async def test_canceled_currentness_retires_only_local_owner_admission(self):
  grant=await self.gate.admit(self.peer,wire());entered=asyncio.Event();release=asyncio.Event();original=self.gate._native_current
  async def wait(*args):entered.set();await release.wait();return True
  self.gate._native_current=wait
  task=asyncio.create_task(self.gate.current(self.peer,grant));await asyncio.wait_for(entered.wait(),2)
  task.cancel();await asyncio.gather(task,return_exceptions=True);self.gate._native_current=original
  with self.assertRaises(ValueError):await self.gate.current(self.peer,grant)
  self.assertEqual(len(self.journal),1)
 async def test_expired_commit_is_denied_before_another_authority_lookup(self):
  original=self.gate._native_current;reserve=self.gate._reserve;checks=0
  async def current(*args):
   nonlocal checks
   checks+=1;return await original(*args)
  async def expired(*args):
   receipt=await reserve(*args);self.state['wall']=104000;return receipt
  self.gate._native_current=current;self.gate._reserve=expired
  with self.assertRaises(ValueError):await self.gate.admit(self.peer,wire())
  self.assertEqual(checks,1);self.assertEqual(len(self.gate._records),0);self.assertEqual(len(self.journal),1)
 async def test_canceled_reservation_cannot_publish_late_success(self):
  entered=asyncio.Event();release=asyncio.Event();committed=asyncio.Event();original=self.gate._reserve
  async def late(*args):
   entered.set()
   try:await release.wait()
   except asyncio.CancelledError:await release.wait()
   receipt=await original(*args);committed.set();return receipt
  self.gate._reserve=late;task=asyncio.create_task(self.gate.admit(self.peer,wire()))
  await asyncio.wait_for(entered.wait(),2);task.cancel();release.set()
  result=(await asyncio.gather(task,return_exceptions=True))[0]
  await asyncio.wait_for(committed.wait(),2)
  if hasattr(self.gate,'_admission_tasks'):await asyncio.gather(*tuple(self.gate._admission_tasks),return_exceptions=True)
  self.assertIsInstance(result,asyncio.CancelledError);self.assertEqual(len(self.gate._records),0);self.assertEqual(len(self.journal),1)
 async def test_native_resolver_uncancel_cannot_restore_canceled_admission(self):
  entered=asyncio.Event();release=asyncio.Event();original=self.gate._resolve
  async def late(*args):
   entered.set()
   try:await release.wait()
   except asyncio.CancelledError:
    asyncio.current_task().uncancel();await release.wait()
   return await original(*args)
  self.gate._resolve=late;task=asyncio.create_task(self.gate.admit(self.peer,wire()))
  await asyncio.wait_for(entered.wait(),2);task.cancel();release.set()
  result=(await asyncio.gather(task,return_exceptions=True))[0]
  if hasattr(self.gate,'_admission_tasks'):await asyncio.gather(*tuple(self.gate._admission_tasks),return_exceptions=True)
  self.assertIsInstance(result,asyncio.CancelledError);self.assertEqual(self.state['reserve'],0);self.assertEqual(len(self.gate._records),0)
 async def test_canceled_unsettled_admissions_keep_capacity(self):
  ready=asyncio.Event();release=asyncio.Event();entered=0;original=self.gate._resolve
  async def late(*args):
   nonlocal entered
   entered+=1
   if entered==32:ready.set()
   try:await release.wait()
   except asyncio.CancelledError:await release.wait()
   return await original(*args)
  self.gate._resolve=late
  tasks=[asyncio.create_task(self.gate.admit(self.peer,wire(n))) for n in range(32)]
  try:
   await asyncio.wait_for(ready.wait(),2)
   for task in tasks:task.cancel()
   done,_=await asyncio.wait(tasks,timeout=1);self.assertEqual(len(done),32)
   with self.assertRaises(ValueError):await self.gate.admit(self.peer,wire(33))
   self.assertEqual(entered,32)
  finally:
   release.set();await asyncio.gather(*tasks,return_exceptions=True)
   if hasattr(self.gate,'_admission_tasks'):await asyncio.gather(*tuple(self.gate._admission_tasks),return_exceptions=True)
  self.assertEqual(len(self.gate._records),0);self.assertEqual(self.state['reserve'],0)
 async def test_native_current_uncancel_cannot_restore_canceled_context(self):
  grant=await self.gate.admit(self.peer,wire());entered=asyncio.Event();release=asyncio.Event();original=self.gate._native_current
  async def late(*args):
   entered.set()
   try:await release.wait()
   except asyncio.CancelledError:
    asyncio.current_task().uncancel();await release.wait()
   return True
  self.gate._native_current=late;task=asyncio.create_task(self.gate.current(self.peer,grant))
  await asyncio.wait_for(entered.wait(),2);task.cancel();release.set()
  result=(await asyncio.gather(task,return_exceptions=True))[0]
  if hasattr(self.gate,'_current_tasks'):await asyncio.gather(*tuple(self.gate._current_tasks),return_exceptions=True)
  self.gate._native_current=original
  self.assertIsInstance(result,asyncio.CancelledError)
  with self.assertRaises(ValueError):await self.gate.current(self.peer,grant)
if __name__=='__main__':unittest.main(verbosity=2)
