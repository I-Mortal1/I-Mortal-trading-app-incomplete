"""I_Mortal capture fixtures; no real connection, capture or native verification."""
import asyncio,hashlib,json,sys,unittest
from dataclasses import replace
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_catalog_capture import MarketCatalogCaptureGate,NativeCatalogCapture
from market_journal_receiver import parse_journal_operation
from test_market_catalog_review import fixture as metadata

def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
class Tests(unittest.IsolatedAsyncioTestCase):
 def setUp(self):
  self.peer=object();self.state=dict(wall=100000,tick=100,captures=0,verifies=0,allowed=True)
  self.raw=encode(metadata());self.pin=hashlib.sha256(self.raw).hexdigest();self.database='a'*64;self.epoch='b'*64
  packet=dict(protocol='imortal-market-journal-operation-v1',operation='reserve',account_ref='1'*64,epoch_ref='2'*64,catalog_ref='3'*64,request_id='4'*32,request_digest='5'*64,reservation_id='6'*32,expires_ms=104000,command_id='7'*32,store_epoch=self.epoch)
  self.operation=parse_journal_operation(encode(packet),store_epoch=self.epoch)
  async def capture(peer,operation,challenge):
   self.state['captures']+=1
   if self.state.get('saved') is not None:return self.state['saved']
   value=NativeCatalogCapture(challenge.nonce,challenge.operation_digest,self.database,self.epoch,'c'*64,100000,100900,self.raw)
   if self.state.get('patch'):value=replace(value,**self.state['patch'])
   if self.state.get('save'):self.state['saved']=value
   if self.state.get('late'):self.state['tick']=101
   return value
  async def verify(peer,operation,challenge,capture):
   self.state['verifies']+=1
   return peer is self.peer and self.state['allowed'] and capture.connection_ref=='c'*64
  self.ports=dict(capture_native=capture,verify_native=verify,catalog_digest=self.pin,database_ref=self.database,store_epoch=self.epoch,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
  self.gate=MarketCatalogCaptureGate(**self.ports)
 async def test_positive_capture_currentness_and_retirement(self):
  lease=await self.gate.capture(self.peer,self.operation)
  self.assertTrue(await self.gate.require_current(lease,self.peer,self.operation))
  self.assertNotIn(self.pin,repr(lease));self.gate.retire(lease)
  with self.assertRaises(ValueError):await self.gate.require_current(lease,self.peer,self.operation)
 async def test_wrong_challenge_operation_database_or_epoch_denies(self):
  for patch in [dict(nonce='0'*64),dict(operation_digest='0'*64),dict(database_ref='d'*64),dict(store_epoch='d'*64),dict(captured_ms=99999),dict(captured_ms=100001),dict(expires_ms=101001)]:
   self.setUp();self.state['patch']=patch
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_CATALOG_CAPTURE_REQUIRED$'):await self.gate.capture(self.peer,self.operation)
   self.assertEqual(len(self.gate._records),0)
 async def test_old_capture_cannot_answer_fresh_challenge(self):
  self.state['save']=True;await self.gate.capture(self.peer,self.operation)
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,self.operation)
 async def test_native_connection_provenance_is_mandatory(self):
  self.state['patch']=dict(connection_ref='d'*64)
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,self.operation)
 async def test_self_reported_catalog_change_fails_pinned_review(self):
  self.state['patch']=dict(catalog_wire=encode({**metadata(),'database_ref':'d'*64}))
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,self.operation)
 async def test_late_capture_cannot_create_lease_with_frozen_wall(self):
  self.state['late']=True
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,self.operation)
  self.assertEqual(len(self.gate._records),0)
 async def test_revocation_retires_lease(self):
  lease=await self.gate.capture(self.peer,self.operation);self.state['allowed']=False
  with self.assertRaises(ValueError):await self.gate.require_current(lease,self.peer,self.operation)
  self.state['allowed']=True
  with self.assertRaises(ValueError):await self.gate.require_current(lease,self.peer,self.operation)
 async def test_foreign_peer_or_operation_cannot_use_or_evict_lease(self):
  lease=await self.gate.capture(self.peer,self.operation)
  with self.assertRaises(ValueError):await self.gate.require_current(lease,object(),self.operation)
  with self.assertRaises(ValueError):await self.gate.require_current(lease,self.peer,replace(self.operation))
  self.assertTrue(await self.gate.require_current(lease,self.peer,self.operation))
 async def test_lease_expiry_and_close_deny(self):
  lease=await self.gate.capture(self.peer,self.operation);self.state['tick']=100.9
  with self.assertRaises(ValueError):await self.gate.require_current(lease,self.peer,self.operation)
  self.gate.close()
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,self.operation)
 async def test_missing_native_port_and_unapproved_pin_have_no_fallback(self):
  with self.assertRaises(TypeError):MarketCatalogCaptureGate()
  with self.assertRaises(ValueError):MarketCatalogCaptureGate(**{**self.ports,'catalog_digest':'0'*64})
  with self.assertRaises(ValueError):MarketCatalogCaptureGate(**{**self.ports,'verify_native':lambda *args:True})
 async def test_invalid_operation_denies_before_capture(self):
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,replace(self.operation,request_digest='0'*64))
  self.assertEqual(self.state['captures'],0)
 async def test_clock_rollback_closes_gate(self):
  lease=await self.gate.capture(self.peer,self.operation);self.state['wall']=99999
  with self.assertRaises(ValueError):await self.gate.require_current(lease,self.peer,self.operation)
  self.state['wall']=100001
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,self.operation)
 async def test_late_currentness_reply_cannot_extend_lease(self):
  lease=await self.gate.capture(self.peer,self.operation)
  original=self.gate._verify
  async def late(*args):
   result=await original(*args);self.state['tick']=101;return result
  self.gate._verify=late
  with self.assertRaises(ValueError):await self.gate.require_current(lease,self.peer,self.operation)
  self.assertEqual(len(self.gate._records),0)
 async def test_canceled_unsettled_capture_keeps_capacity_without_issuing_leases(self):
  ready=asyncio.Event();release=asyncio.Event();entered=0
  async def stubborn(peer,operation,challenge):
   nonlocal entered
   entered+=1
   if entered==32:ready.set()
   try:await release.wait()
   except asyncio.CancelledError:await release.wait()
   return NativeCatalogCapture(challenge.nonce,challenge.operation_digest,self.database,self.epoch,'c'*64,100000,100900,self.raw)
  gate=MarketCatalogCaptureGate(**{**self.ports,'capture_native':stubborn})
  tasks=[asyncio.create_task(gate.capture(self.peer,self.operation)) for _ in range(32)]
  try:
   await asyncio.wait_for(ready.wait(),2)
   for task in tasks:task.cancel()
   await asyncio.gather(*tasks,return_exceptions=True)
   with self.assertRaises(ValueError):await gate.capture(self.peer,self.operation)
   self.assertEqual(entered,32);self.assertEqual(len(gate._records),0)
  finally:
   release.set();await asyncio.gather(*tasks,return_exceptions=True)
   await asyncio.gather(*tuple(gate._pending),return_exceptions=True)
  self.assertEqual(len(gate._records),0)
 async def test_expired_reserve_denies_before_capture_and_lease_cannot_outlive_request(self):
  def operation_with_expiry(expiry):
   packet=json.loads(self.operation.wire);packet['expires_ms']=expiry
   return parse_journal_operation(encode(packet),store_epoch=self.epoch)
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,operation_with_expiry(100000))
  self.assertEqual(self.state['captures'],0)
  with self.assertRaises(ValueError):await self.gate.capture(self.peer,operation_with_expiry(100500))
  self.assertEqual(len(self.gate._records),0)
 async def test_lease_expiry_while_dispatching_capture_result_is_withheld(self):
  from unittest.mock import patch
  real_wait=asyncio.wait
  async def delayed(*args,**kwargs):
   result=await real_wait(*args,**kwargs);self.state['tick']=100.95;return result
  with patch('market_catalog_capture.asyncio.wait',delayed):
   with self.assertRaises(ValueError):await self.gate.capture(self.peer,self.operation)
  self.assertEqual(len(self.gate._records),0)
if __name__=='__main__':unittest.main(verbosity=2)
