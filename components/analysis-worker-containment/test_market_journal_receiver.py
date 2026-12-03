"""I_Mortal receiver software fixtures, NOT native identity or committed SQL."""
import asyncio,hashlib,json,sys,unittest
from dataclasses import replace
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_dispatch import MarketAdmission
from market_journal_channel import MarketJournalChannel
from market_journal_receiver import MarketJournalReceiver,JournalPeerBinding,CommittedJournalResult

def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
class Tests(unittest.IsolatedAsyncioTestCase):
 def setUp(self):
  self.peer=object();self.store_epoch='c'*64;self.grant=MarketAdmission('account-a','uniswap-base','a'*32,'b'*64,104000,None,'epoch-a')
  self.state=dict(wall=100000,tick=100,allowed=True,auth=0,consume=0,backend=0);self.nonces=set();self.operations=[]
  fields=MarketJournalChannel(exchange_once=self.unused,current=self.unused,store_epoch=self.store_epoch)._fields(self.grant,'d'*32)
  self.packet=dict(protocol='imortal-market-journal-operation-v1',operation='reserve',command_id='e'*32,store_epoch=self.store_epoch,**fields)
  async def auth(peer,operation):
   self.state['auth']+=1
   if peer is not self.peer:raise RuntimeError('synthetic-private-native-detail')
   return JournalPeerBinding(fields['account_ref'],fields['epoch_ref'],fields['catalog_ref'],self.store_epoch,'f'*64,fields['request_id'],fields['request_digest'],operation.operation)
  async def current(peer,binding,operation):return self.state['allowed']
  async def consume(peer,binding,operation,require_current):
   self.assertTrue(await require_current())
   self.state['consume']+=1
   if operation.command_id in self.nonces or self.state.get('deny_nonce'):return False
   self.nonces.add(operation.command_id);return True
  async def backend(peer,binding,operation,require_current):
   self.assertIs(peer,self.peer);self.assertTrue(await require_current())
   self.state['backend']+=1;self.operations.append(operation.operation)
   if self.state.get('wait'):self.entered.set();await self.release.wait()
   if self.state.get('revoke'):self.state['allowed']=False
   if self.state.get('late'):self.state['tick']=105
   result=CommittedJournalResult(operation.digest,self.store_epoch,operation.reservation_id,True,1)
   return replace(result,**self.state.get('patch',{}))
  self.ports=dict(authenticate=auth,current=current,consume_command=consume,reserve_committed=backend,outcome_committed=backend,store_epoch=self.store_epoch,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
  self.receiver=MarketJournalReceiver(**self.ports)
 async def unused(self,*args):raise RuntimeError('unused fixture port')
 async def send(self,packet=None):return await self.receiver.exchange_once(self.peer,encode(self.packet if packet is None else packet))
 async def test_channel_receiver_positive_reserve_and_outcome_mapping(self):
  async def current(*args):return True
  channel=MarketJournalChannel(exchange_once=self.receiver.exchange_once,current=current,store_epoch=self.store_epoch,wall_ms=self.ports['wall_ms'],monotonic=self.ports['monotonic'])
  receipt=await channel.reserve(self.peer,self.grant);self.assertTrue(await channel.record_outcome(self.peer,self.grant,receipt,'observed'))
  self.assertEqual(self.operations,['reserve','record-outcome'])
 async def test_malformed_or_extra_authority_never_authenticates(self):
  for raw in [b'{}',b'\xff',b'x'*2049,encode({**self.packet,'sql':'synthetic forbidden'}),encode({**self.packet,'operation':'delete'}),b' '+encode(self.packet)]:
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):await self.receiver.exchange_once(self.peer,raw)
  self.assertEqual(self.state['auth'],0);self.assertEqual(self.state['backend'],0)
 async def test_wire_account_cannot_replace_native_peer_scope(self):
  with self.assertRaises(ValueError):await self.send({**self.packet,'account_ref':'0'*64})
  self.assertEqual(self.state['consume'],0);self.assertEqual(self.state['backend'],0)
 async def test_wrong_store_epoch_denies_before_authority_lookup(self):
  with self.assertRaises(ValueError):await self.send({**self.packet,'store_epoch':'0'*64})
  self.assertEqual(self.state['auth'],0)
 async def test_wire_request_cannot_override_native_binding(self):
  for field,value in [('request_id','0'*32),('request_digest','0'*64)]:
   with self.assertRaises(ValueError):await self.send({**self.packet,field:value})
  self.assertEqual(self.state['consume'],0);self.assertEqual(self.state['backend'],0)
 async def test_revoked_scope_denies_before_nonce_and_backend(self):
  self.state['allowed']=False
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.state['consume'],0);self.assertEqual(self.state['backend'],0)
 async def test_independent_nonce_rejection_never_reaches_backend(self):
  self.state['deny_nonce']=True
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.state['backend'],0)
 async def test_uncommitted_or_wrong_backend_result_never_acknowledges(self):
  for patch in [dict(committed=False),dict(affected=0),dict(affected=True),dict(operation_digest='0'*64),dict(store_epoch='0'*64),dict(reservation_id='0'*32)]:
   self.setUp();self.state['patch']=patch
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):await self.send()
   self.assertEqual(self.state['backend'],1)
 async def test_revocation_after_commit_withholds_ack_and_nonce_stays_consumed(self):
  self.state['revoke']=True
  with self.assertRaises(ValueError):await self.send()
  self.state['revoke']=False;self.state['allowed']=True
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.state['backend'],1)
 async def test_replayed_command_cannot_execute_twice(self):
  await self.send()
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.state['backend'],1)
 async def test_late_backend_result_is_withheld(self):
  self.state['late']=True
  with self.assertRaises(ValueError):await self.send()
 async def test_duplicate_inflight_cannot_release_first_owner(self):
  self.state['wait']=True;self.entered=asyncio.Event();self.release=asyncio.Event()
  first=asyncio.create_task(self.send());await asyncio.wait_for(self.entered.wait(),2)
  try:
   with self.assertRaises(ValueError):await self.send()
   self.assertEqual(len(self.receiver._inflight),1);self.assertEqual(self.state['consume'],1)
  finally:self.release.set()
  self.assertEqual(json.loads(await first)['committed'],True);self.assertEqual(self.state['backend'],1)
 async def test_no_generic_sql_credentials_or_backend_fallback(self):
  for name in ['sql','connection_string','credentials','shell','fetch']:
   with self.assertRaises(TypeError):MarketJournalReceiver(**self.ports,**{name:object()})
  bad={**self.ports,'reserve_committed':lambda *args:True}
  with self.assertRaises(ValueError):MarketJournalReceiver(**bad)
 async def test_consumption_currentness_callback_cannot_be_reused_after_completion(self):
  saved=[];original=self.ports['consume_command']
  async def consume(peer,binding,operation,current):
   saved.append(current);return await original(peer,binding,operation,current)
  self.receiver=MarketJournalReceiver(**{**self.ports,'consume_command':consume})
  await self.send()
  with self.assertRaises(ValueError):await saved[0]()
  self.assertEqual(self.state['backend'],1)
 async def test_revocation_at_consumption_point_prevents_burn_and_execution(self):
  original=self.ports['consume_command']
  async def consume(peer,binding,operation,current):
   self.state['allowed']=False
   return await original(peer,binding,operation,current)
  self.receiver=MarketJournalReceiver(**{**self.ports,'consume_command':consume})
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.nonces,set());self.assertEqual(self.state['backend'],0)
 async def test_revocation_at_each_backend_action_prevents_mutation(self):
  for operation in ('reserve','record-outcome'):
   self.setUp();packet={**self.packet,'operation':operation}
   if operation=='record-outcome':packet['outcome']='observed'
   port='reserve_committed' if operation=='reserve' else 'outcome_committed'
   original=self.ports[port]
   async def backend(peer,binding,command,current):
    self.state['allowed']=False
    return await original(peer,binding,command,current)
   self.receiver=MarketJournalReceiver(**{**self.ports,port:backend})
   with self.subTest(operation=operation),self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):
    await self.send(packet)
   self.assertEqual(self.state['backend'],0)
   self.assertEqual(self.nonces,{packet['command_id']})
 async def test_reservation_expiry_at_backend_action_prevents_mutation(self):
  original=self.ports['reserve_committed']
  async def backend(peer,binding,command,current):
   self.state['wall']=command.expires_ms
   return await original(peer,binding,command,current)
  self.receiver=MarketJournalReceiver(**{**self.ports,'reserve_committed':backend})
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):
   await self.send()
  self.assertEqual(self.state['backend'],0)
  self.assertEqual(self.nonces,{self.packet['command_id']})
 async def test_backend_action_currentness_failure_is_sanitized_without_refund(self):
  original=self.ports['current']
  async def current(*args):
   if self.state.get('backend_boundary'):raise RuntimeError('PUBLIC REJECTION CANARY')
   return await original(*args)
  backend=self.ports['reserve_committed']
  async def reserve(*args):
   self.state['backend_boundary']=True
   return await backend(*args)
  self.receiver=MarketJournalReceiver(**{**self.ports,'current':current,'reserve_committed':reserve})
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):
   await self.send()
  self.assertEqual(self.state['backend'],0)
  self.assertEqual(self.nonces,{self.packet['command_id']})
 async def test_expiry_at_consumption_point_prevents_burn_and_execution(self):
  original=self.ports['consume_command']
  async def consume(peer,binding,operation,current):
   self.state['wall']=self.packet['expires_ms']
   return await original(peer,binding,operation,current)
  self.receiver=MarketJournalReceiver(**{**self.ports,'consume_command':consume})
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(self.nonces,set());self.assertEqual(self.state['backend'],0)
 async def test_cancellation_ignoring_consumer_cannot_use_retired_currentness(self):
  original=self.ports['consume_command'];entered=asyncio.Event();release=asyncio.Event()
  async def consume(peer,binding,operation,current):
   entered.set()
   try:await release.wait()
   except asyncio.CancelledError:
    asyncio.current_task().uncancel();await release.wait()
   return await original(peer,binding,operation,current)
  self.receiver=MarketJournalReceiver(**{**self.ports,'consume_command':consume})
  task=asyncio.create_task(self.send())
  try:
   await asyncio.wait_for(entered.wait(),2);task.cancel()
   self.assertIsInstance((await asyncio.gather(task,return_exceptions=True))[0],asyncio.CancelledError)
  finally:
   release.set()
   if not task.done():task.cancel()
   await asyncio.gather(task,return_exceptions=True)
   await asyncio.gather(*tuple(self.receiver._pending),return_exceptions=True)
  self.assertEqual(self.nonces,set());self.assertEqual(self.state['backend'],0)
 async def test_legacy_consumer_signature_has_no_compatibility_fallback(self):
  calls=[]
  async def consume(peer,binding,operation):calls.append(True);return True
  self.receiver=MarketJournalReceiver(**{**self.ports,'consume_command':consume})
  with self.assertRaises(ValueError):await self.send()
  self.assertEqual(calls,[]);self.assertEqual(self.state['backend'],0)
if __name__=='__main__':unittest.main(verbosity=2)
