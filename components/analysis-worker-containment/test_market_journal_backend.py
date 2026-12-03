"""I_Mortal full public SOFTWARE pipeline; no real DB, identity or native commit."""
import asyncio,hashlib,json,sys,unittest
from dataclasses import replace
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_market_catalog_review import fixture as metadata
from market_dispatch import MarketAdmission
from market_catalog_capture import MarketCatalogCaptureGate,NativeCatalogCapture
from market_journal_backend import CatalogJournalBackend
from market_journal_channel import MarketJournalChannel
from market_journal_receiver import MarketJournalReceiver,JournalPeerBinding,CommittedJournalResult,parse_journal_operation

def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
class Tests(unittest.IsolatedAsyncioTestCase):
 def setUp(self):
  self.peer=object();self.epoch='b'*64;self.state=dict(wall=100000,tick=100,allowed=True,captures=0,verifies=0,attempts=0);self.commands=set();self.rows={};self.saved_current=[]
  self.grant=MarketAdmission('account-a','uniswap-base','a'*32,'d'*64,104000,None,'epoch-a');raw=encode(metadata());pin=hashlib.sha256(raw).hexdigest()
  async def capture(peer,operation,challenge):
   self.state['captures']+=1
   if self.state.get('revoke_capture'):self.state['allowed']=False
   return NativeCatalogCapture(challenge.nonce,operation.digest,'a'*64,self.epoch,'c'*64,100000,100900,raw)
  async def verify(peer,operation,challenge,capture):
   self.state['verifies']+=1
   if self.state.get('revoke_verify') and self.state['verifies']>=3:self.state['allowed']=False
   return peer is self.peer and capture.connection_ref=='c'*64
  async def execute(peer,operation,call,challenge,capture,current):
   await current();self.saved_current.append(current);self.state['attempts']+=1
   if self.state.get('wait'):self.entered.set();await self.release.wait()
   if self.state.get('revoke_execute'):self.state['allowed']=False
   key=(operation.account_ref,operation.request_id);affected=0
   if operation.operation=='reserve' and key not in self.rows:self.rows[key]=(operation.reservation_id,'reserved');affected=1
   if operation.operation=='record-outcome' and self.rows.get(key)==(operation.reservation_id,'reserved'):self.rows[key]=(operation.reservation_id,operation.outcome);affected=1
   return CommittedJournalResult(operation.digest,self.epoch,operation.reservation_id,True,affected)
  self.gate=MarketCatalogCaptureGate(capture_native=capture,verify_native=verify,execute_native=execute,catalog_digest=pin,database_ref='a'*64,store_epoch=self.epoch,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
  self.backend=CatalogJournalBackend(catalog_gate=self.gate,store_epoch=self.epoch)
  async def channel_current(*args):return True  # Receiver owns independent account authority in this fixture.
  temp=MarketJournalChannel(exchange_once=self.unused,current=channel_current,store_epoch=self.epoch)
  fields=temp._fields(self.grant,'e'*32)
  self.packet=dict(protocol='imortal-market-journal-operation-v1',operation='reserve',command_id='f'*32,store_epoch=self.epoch,**fields)
  async def auth(peer,operation):
   if peer is not self.peer:raise ValueError('synthetic-native-detail')
   return JournalPeerBinding(fields['account_ref'],fields['epoch_ref'],fields['catalog_ref'],self.epoch,'a'*64,fields['request_id'],fields['request_digest'],operation.operation)
  async def current(peer,binding,operation):return peer is self.peer and self.state['allowed']
  async def consume(peer,binding,operation,require_current):
   self.assertTrue(await require_current())
   if operation.command_id in self.commands:return False
   self.commands.add(operation.command_id);return True
  self.auth=auth;self.receiver=MarketJournalReceiver(authenticate=auth,current=current,consume_command=consume,reserve_committed=self.backend.reserve_committed,outcome_committed=self.backend.outcome_committed,store_epoch=self.epoch,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
  self.channel=MarketJournalChannel(exchange_once=self.receiver.exchange_once,current=channel_current,store_epoch=self.epoch,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
 async def unused(self,*args):raise ValueError('unused fixture port')
 async def test_complete_reserve_and_terminal_outcome_pipeline(self):
  receipt=await self.channel.reserve(self.peer,self.grant)
  self.assertTrue(await self.channel.record_outcome(self.peer,self.grant,receipt,'observed'))
  self.assertEqual(self.state['attempts'],2);self.assertEqual(list(self.rows.values()),[(receipt.reservation_id,'observed')]);self.assertEqual(len(self.gate._records),0)
 async def test_duplicate_request_cannot_issue_second_receipt(self):
  await self.channel.reserve(self.peer,self.grant)
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(len(self.rows),1);self.assertEqual(len(self.gate._records),0)
 async def test_revocation_during_capture_prevents_native_effect(self):
  self.state['revoke_capture']=True
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(self.state['attempts'],0);self.assertEqual(len(self.gate._records),0);self.assertEqual(len(self.commands),1)
 async def test_revocation_during_catalog_verify_blocks_native_effect(self):
  self.state['revoke_verify']=True
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(self.state['attempts'],0);self.assertEqual(len(self.gate._records),0)
 async def test_post_effect_revocation_withholds_ack_preserving_fixture_tombstone(self):
  self.state['revoke_execute']=True
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(len(self.rows),1);self.assertEqual(len(self.gate._records),0)
 async def test_missing_native_executor_denies_without_effect(self):
  self.gate._execute=None
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(self.state['attempts'],0);self.assertEqual(len(self.gate._records),0)
 async def test_cancellation_retires_lease_and_receiver_authority(self):
  self.state['wait']=True;self.entered=asyncio.Event();self.release=asyncio.Event()
  task=asyncio.create_task(self.channel.reserve(self.peer,self.grant));await asyncio.wait_for(self.entered.wait(),2)
  task.cancel();await asyncio.gather(task,return_exceptions=True)
  await asyncio.gather(*tuple(self.channel._pending),return_exceptions=True)
  await asyncio.gather(*tuple(self.receiver._pending),return_exceptions=True)
  await asyncio.gather(*tuple(self.gate._execution_tasks),return_exceptions=True)
  self.assertEqual(len(self.gate._records),0);self.assertEqual(len(self.rows),0)
  with self.assertRaises(ValueError):await self.saved_current[0]()
 async def test_direct_wrong_binding_or_method_denies_before_capture(self):
  operation=parse_journal_operation(encode(self.packet),store_epoch=self.epoch);binding=await self.auth(self.peer,operation);calls=0
  async def current():
   nonlocal calls
   calls+=1;return True
  with self.assertRaises(ValueError):await self.backend.reserve_committed(self.peer,replace(binding,request_digest='0'*64),operation,current)
  with self.assertRaises(ValueError):await self.backend.outcome_committed(self.peer,binding,operation,current)
  self.assertEqual(calls,0);self.assertEqual(self.state['captures'],0)
 async def test_missing_request_lifetime_callback_denies_before_capture(self):
  operation=parse_journal_operation(encode(self.packet),store_epoch=self.epoch);binding=await self.auth(self.peer,operation)
  with self.assertRaises(ValueError):await self.backend.reserve_committed(self.peer,binding,operation,None)
  self.assertEqual(self.state['captures'],0)
 async def test_no_generic_sql_or_connection_backend_argument(self):
  for field in ['sql','connection','credentials','executor']:
   with self.assertRaises(TypeError):CatalogJournalBackend(catalog_gate=self.gate,store_epoch=self.epoch,**{field:object()})
class CommandConsumerChecks(unittest.IsolatedAsyncioTestCase):
 def setUp(self):
  import test_market_command_mapping as fixture
  from market_journal_backend import CommandLedgerConsumer
  self.cls=CommandLedgerConsumer;self.fixture=fixture.Tests('test_fixed_signature_types_order_and_original_wire_digest');self.fixture.setUp()
  self.binding,self.operation=self.fixture.fixture();self.peer=object()
  self.state=dict(wall=100000,tick=100,allowed=True,commits=0,verifies=0);self.saved=[]
  async def authority():return self.state['allowed']
  async def consume(peer,binding,operation,call,current):
   await current();self.saved.append(current);self.state['commits']+=1
   if self.state.get('revoke'):self.state['allowed']=False
   if self.state.get('late'):self.state['wall']=104000
   value=self.fixture.ack(binding,operation);value.update(self.state.get('patch',{}))
   return self.fixture.encode(value)
  async def verify(peer,binding,operation,call,wire,store,epoch,current):
   await current();self.state['verifies']+=1
   return self.state.get('verified',True)
  self.authority=authority
  self.ports=dict(consume_native=consume,verify_native=verify,store_epoch=self.fixture.epoch,command_store_ref='a'*64,command_store_epoch='b'*64,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
  self.consumer=self.cls(**self.ports)
 async def send(self):return await self.consumer.consume_command(self.peer,self.binding,self.operation,self.authority)
 async def test_positive_requires_verifier_and_retires_callback(self):
  self.assertIs(await self.send(),True);self.assertEqual(self.state['verifies'],1)
  with self.assertRaises(ValueError):await self.saved[0]()
 async def test_missing_native_ports_or_invalid_pins_deny(self):
  for change in ({'consume_native':None},{'verify_native':lambda *a:True},{'command_store_ref':'0'*64},{'command_store_epoch':'bad'}):
   with self.assertRaises(ValueError):self.cls(**{**self.ports,**change})
 async def test_binding_drift_denies_before_native_effect(self):
  with self.assertRaises(ValueError):await self.consumer.consume_command(self.peer,replace(self.binding,account_ref='0'*64),self.operation,self.authority)
  self.assertEqual(self.state['commits'],0)
 async def test_wrong_ack_denies_before_verifier(self):
  self.state['patch']={'command_store_ref':'0'*64}
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.state['commits'],1);self.assertEqual(self.state['verifies'],0)
 async def test_false_or_truthy_verification_never_succeeds(self):
  for value in (False,1,'true'):
   self.state['verified']=value
   with self.assertRaises(ValueError):await self.send()
 async def test_post_commit_revocation_withholds_success_without_refund(self):
  self.state['revoke']=True
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.state['commits'],1);self.assertEqual(self.state['verifies'],0)
 async def test_late_commit_result_is_withheld(self):
  self.state['late']=True
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.state['commits'],1);self.assertEqual(self.state['verifies'],0)
 async def test_cancel_ignoring_native_callback_cannot_use_retired_authority(self):
  entered,release=asyncio.Event(),asyncio.Event();original=self.ports['consume_native']
  async def consume(*args):
   entered.set()
   try:await release.wait()
   except asyncio.CancelledError:
    asyncio.current_task().uncancel();await release.wait()
   return await original(*args)
  self.consumer=self.cls(**{**self.ports,'consume_native':consume});task=asyncio.create_task(self.send())
  try:
   await asyncio.wait_for(entered.wait(),2);task.cancel()
   self.assertIsInstance((await asyncio.gather(task,return_exceptions=True))[0],asyncio.CancelledError)
  finally:
   release.set()
   if not task.done():task.cancel()
   await asyncio.gather(task,return_exceptions=True)
   await asyncio.gather(*tuple(self.consumer._pending),return_exceptions=True)
  self.assertEqual(self.state['commits'],0)
 async def test_close_and_backward_clock_deny(self):
  await self.send();self.state['tick']=99
  with self.assertRaises(ValueError):await self.send()
  self.state['tick']=101
  with self.assertRaises(ValueError):await self.send()

 async def test_revoked_authority_denies_before_native_commit(self):
  self.state['allowed']=False
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.state['commits'],0)
 async def test_expired_or_overlong_reserve_denies_before_native_commit(self):
  for expiry in (99000,100000,106000):
   binding,op=self.fixture.fixture(expires_ms=expiry)
   with self.assertRaises(ValueError):await self.consumer.consume_command(self.peer,binding,op,self.authority)
  self.assertEqual(self.state['commits'],0)
 async def test_cancelled_tasks_retain_capacity_until_native_settlement(self):
  entered,release=asyncio.Event(),asyncio.Event();count=0;original=self.ports['consume_native']
  async def consume(*args):
   nonlocal count
   count+=1
   if count==32:entered.set()
   try:await release.wait()
   except asyncio.CancelledError:
    asyncio.current_task().uncancel();await release.wait()
   return await original(*args)
  self.consumer=self.cls(**{**self.ports,'consume_native':consume})
  tasks=[asyncio.create_task(self.send()) for _ in range(32)]
  try:
   await asyncio.wait_for(entered.wait(),2)
   for task in tasks:task.cancel()
   await asyncio.gather(*tasks,return_exceptions=True)
   self.assertEqual(len(self.consumer._pending),32)
   with self.assertRaises(ValueError):await self.send()
   self.assertEqual(count,32)
  finally:
   release.set()
   for task in tasks:
    if not task.done():task.cancel()
   await asyncio.gather(*tasks,return_exceptions=True)
   await asyncio.gather(*tuple(self.consumer._pending),return_exceptions=True)
  self.assertEqual(self.state['commits'],0)
 async def test_cancellation_ignoring_verifier_cannot_publish(self):
  entered,release=asyncio.Event(),asyncio.Event();original=self.ports['verify_native']
  async def verify(*args):
   result=await original(*args);entered.set()
   try:await release.wait()
   except asyncio.CancelledError:
    asyncio.current_task().uncancel();await release.wait()
   return result
  self.consumer=self.cls(**{**self.ports,'verify_native':verify});task=asyncio.create_task(self.send())
  try:
   await asyncio.wait_for(entered.wait(),2);task.cancel()
   self.assertIsInstance((await asyncio.gather(task,return_exceptions=True))[0],asyncio.CancelledError)
  finally:
   release.set()
   if not task.done():task.cancel()
   await asyncio.gather(task,return_exceptions=True)
   await asyncio.gather(*tuple(self.consumer._pending),return_exceptions=True)
  self.assertEqual(self.state['commits'],1)

if __name__=='__main__':unittest.main(verbosity=2)
