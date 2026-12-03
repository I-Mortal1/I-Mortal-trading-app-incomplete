"""I_Mortal fixed native journal channel SOFTWARE fixtures, no database/network."""
import asyncio,hashlib,json,sys,unittest
from dataclasses import replace
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_dispatch import MarketAdmission
from market_journal_channel import MarketJournalChannel

def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
class Tests(unittest.IsolatedAsyncioTestCase):
 def setUp(self):
  self.peer=object();self.epoch='c'*64;self.grant=MarketAdmission('account-a','uniswap-base','a'*32,'b'*64,104000,None,'epoch-a')
  self.state=dict(wall=100000,tick=100,allowed=True,calls=0);self.operations=[]
  async def current(peer,grant,operation,epoch):return peer is self.peer and self.state['allowed'] and epoch==self.epoch
  async def exchange(peer,wire):
   self.assertIs(peer,self.peer);self.state['calls']+=1;packet=json.loads(wire);self.operations.append(packet)
   response=dict(protocol='imortal-market-journal-result-v1',operation_digest=hashlib.sha256(wire).hexdigest(),store_epoch=self.epoch,committed=True,affected=1,reservation_id=packet['reservation_id'])
   if self.state.get('patch'):response.update(self.state['patch'])
   if self.state.get('fail'):raise RuntimeError('synthetic-native-private-detail')
   if self.state.get('revoke'):self.state['allowed']=False
   if self.state.get('late'):self.state['tick']=105
   if self.state.get('saved') is not None:return self.state['saved']
   data=encode(response)
   if self.state.get('save'):self.state['saved']=data
   return data
  self.ports=dict(exchange_once=exchange,current=current,store_epoch=self.epoch,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
  self.channel=MarketJournalChannel(**self.ports)
 async def test_positive_reservation_then_exact_terminal_outcome(self):
  receipt=await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(receipt.account_id,self.grant.account_id)
  self.assertTrue(await self.channel.record_outcome(self.peer,self.grant,receipt,'observed'))
  self.assertEqual([p['operation'] for p in self.operations],['reserve','record-outcome'])
  self.assertNotIn('sql',self.operations[0]);self.assertNotIn('account_id',self.operations[0])
 async def test_stable_account_reference_independent_of_epoch_and_catalog(self):
  await self.channel.reserve(self.peer,self.grant);await self.channel.reserve(self.peer,replace(self.grant,epoch_id='epoch-b',catalog_id='jupiter-solana'))
  self.assertEqual(self.operations[0]['account_ref'],self.operations[1]['account_ref']);self.assertNotEqual(self.operations[0]['epoch_ref'],self.operations[1]['epoch_ref'])
 async def test_uncommitted_wrong_digest_epoch_reservation_or_count_denies(self):
  for patch in [dict(committed=False),dict(affected=0),dict(affected=True),dict(operation_digest='0'*64),dict(store_epoch='d'*64),dict(reservation_id='0'*32),dict(extra='synthetic-private-detail')]:
   self.setUp();self.state['patch']=patch
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):await self.channel.reserve(self.peer,self.grant)
 async def test_replayed_ack_cannot_authorize_fresh_command(self):
  self.state['save']=True;await self.channel.reserve(self.peer,self.grant)
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
 async def test_denied_currentness_never_reaches_channel(self):
  self.state['allowed']=False
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(self.state['calls'],0)
 async def test_revocation_after_exchange_withholds_receipt(self):
  self.state['revoke']=True
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(self.state['calls'],1)
 async def test_late_committed_reply_cannot_issue_receipt(self):
  self.state['late']=True
  with self.assertRaises(ValueError):await self.channel.reserve(self.peer,self.grant)
 async def test_native_failure_sanitized_without_retry(self):
  self.state['fail']=True
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):await self.channel.reserve(self.peer,self.grant)
  self.assertEqual(self.state['calls'],1)
 async def test_invalid_admission_denies_before_channel(self):
  for grant in [replace(self.grant,account_id='invalid account'),replace(self.grant,request_id='bad'),replace(self.grant,expires_ms=True)]:
   with self.assertRaises(ValueError):await self.channel.reserve(self.peer,grant)
  self.assertEqual(self.state['calls'],0)
 async def test_outcome_cannot_change_scope_or_reopen_reservation(self):
  receipt=await self.channel.reserve(self.peer,self.grant);before=self.state['calls']
  for outcome in ['reserved','reset','delete']:
   with self.assertRaises(ValueError):await self.channel.record_outcome(self.peer,self.grant,receipt,outcome)
  with self.assertRaises(ValueError):await self.channel.record_outcome(self.peer,self.grant,replace(receipt,account_id='other'),'uncertain')
  self.assertEqual(self.state['calls'],before)
 async def test_foreign_peer_never_reaches_channel(self):
  with self.assertRaises(ValueError):await self.channel.reserve(object(),self.grant)
  self.assertEqual(self.state['calls'],0)
 async def test_no_generic_sql_credentials_or_missing_store_epoch_fallback(self):
  for extra in ['sql','connection_string','credentials','fetch','shell']:
   with self.assertRaises(TypeError):MarketJournalChannel(**self.ports,**{extra:object()})
  with self.assertRaises(TypeError):MarketJournalChannel(exchange_once=self.ports['exchange_once'],current=self.ports['current'])
 async def test_invalid_response_encoding_shape_or_size_is_sanitized(self):
  for raw in [b'\xff',b'{}',b'[]',b'x'*2049]:
   self.setUp();self.state['saved']=raw
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):await self.channel.reserve(self.peer,self.grant)
 async def test_canceled_unsettled_native_work_keeps_capacity(self):
  ready=asyncio.Event();release=asyncio.Event();entered=0
  async def stubborn(peer,wire):
   nonlocal entered
   entered+=1
   if entered==32:ready.set()
   try:await release.wait()
   except asyncio.CancelledError:await release.wait()
   packet=json.loads(wire)
   return encode(dict(protocol='imortal-market-journal-result-v1',operation_digest=hashlib.sha256(wire).hexdigest(),store_epoch=self.epoch,committed=True,affected=1,reservation_id=packet['reservation_id']))
  channel=MarketJournalChannel(**{**self.ports,'exchange_once':stubborn})
  tasks=[asyncio.create_task(channel.reserve(self.peer,self.grant)) for _ in range(32)]
  try:
   await asyncio.wait_for(ready.wait(),2)
   for task in tasks:task.cancel()
   await asyncio.gather(*tasks,return_exceptions=True)
   with self.assertRaises(ValueError):await channel.reserve(self.peer,self.grant)
   self.assertEqual(entered,32)
  finally:
   release.set();await asyncio.gather(*tasks,return_exceptions=True)
   await asyncio.gather(*tuple(channel._pending),return_exceptions=True)
if __name__=='__main__':unittest.main(verbosity=2)
