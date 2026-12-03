"""I_Mortal public software dispatch fixtures; no network, keys or processes."""
import asyncio
from dataclasses import replace
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
BASE=Path(__file__).resolve().parent
sys.path.insert(0,str(BASE))
from market_dispatch import MarketDispatcher,MarketAdmission

def encode(value):return json.dumps(value,separators=(',',':')).encode()
def request(token=''):return encode(dict(protocol='imortal-public-market-request-v1',request_id='a'*32,operation='market-page',catalog_id='uniswap-base',page_token=token))
def response(wire,snapshot='snapshot-a'):
 r=json.loads(wire);return encode(dict(protocol='imortal-public-market-response-v1',request_id=r['request_id'],catalog_id=r['catalog_id'],snapshot_id=snapshot,status='available',markets=[dict(market_id='eth-usdc',base_asset_id='eth',quote_asset_id='usdc')],next_page_token=''))
class Tests(unittest.IsolatedAsyncioTestCase):
 def fixture(self,token=''):
  state=dict(wall=100000,tick=100,admit=0,current=0,fetch=0,allowed=True)
  wire=request(token)
  async def admit(peer,raw):
   self.assertIs(peer,self.peer);state['admit']+=1
   return MarketAdmission('account-a','uniswap-base','a'*32,hashlib.sha256(raw).hexdigest(),104000,'snapshot-a' if token else None,'epoch-a')
  async def current(peer,grant):state['current']+=1;return state['allowed']
  async def fetch(grant,raw,check):state['fetch']+=1;await check();return response(raw)
  self.peer=object();ports=dict(admit=admit,current=current,fetch_page=fetch,wall_ms=lambda:state['wall'],monotonic=lambda:state['tick'])
  return state,wire,ports
 async def test_positive_first_and_snapshot_bound_continuation(self):
  for token in ('','opaque-page-reference'):
   state,wire,ports=self.fixture(token);self.assertEqual(await MarketDispatcher(**ports).dispatch(self.peer,wire),response(wire));self.assertEqual(state['fetch'],1)
 async def test_invalid_request_never_reaches_admission(self):
  state,wire,ports=self.fixture();raw=json.loads(wire);raw['url']='http://169.254.169.254/'
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await MarketDispatcher(**ports).dispatch(self.peer,encode(raw))
  self.assertEqual(state['admit'],0)
 async def test_wrong_native_binding_never_fetches(self):
  for field,value in [('catalog_id','other'),('request_id','b'*32),('request_sha256','0'*64),('expires_ms',105001),('snapshot_id','unexpected'),('epoch_id',''),('epoch_id',None)]:
   state,wire,ports=self.fixture();original=ports['admit']
   async def bad(peer,raw):return replace(await original(peer,raw),**{field:value})
   ports['admit']=bad
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await MarketDispatcher(**ports).dispatch(self.peer,wire)
   self.assertEqual(state['fetch'],0)
 async def test_revoked_admission_never_fetches(self):
  state,wire,ports=self.fixture();state['allowed']=False
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await MarketDispatcher(**ports).dispatch(self.peer,wire)
  self.assertEqual(state['fetch'],0)
 async def test_revocation_during_fetch_withholds_response(self):
  state,wire,ports=self.fixture();original=ports['fetch_page']
  async def late(*args):data=await original(*args);state['allowed']=False;return data
  ports['fetch_page']=late
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await MarketDispatcher(**ports).dispatch(self.peer,wire)
 async def test_revocation_after_worker_check_before_publication_denies(self):
  state,wire,ports=self.fixture()
  async def current(*args):
   state['current']+=1
   if state['current']==3:
    asyncio.get_running_loop().call_soon(state.__setitem__,'allowed',False)
   return state['allowed']
  ports['current']=current
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):
   await MarketDispatcher(**ports).dispatch(self.peer,wire)
  self.assertEqual(state['fetch'],1);self.assertEqual(state['current'],4)
 async def test_known_fields_only_response_no_provider_metadata(self):
  state,wire,ports=self.fixture()
  async def bad(*args):data=json.loads(response(wire));data['debug']='synthetic-private-provider-detail';return encode(data)
  ports['fetch_page']=bad
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await MarketDispatcher(**ports).dispatch(self.peer,wire)
 async def test_elapsed_expiry_before_fetch_even_with_frozen_wall(self):
  state,wire,ports=self.fixture();original=ports['admit']
  async def late(*args):grant=await original(*args);state['tick']=105;return grant
  ports['admit']=late
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await MarketDispatcher(**ports).dispatch(self.peer,wire)
  self.assertEqual(state['fetch'],0)
 async def test_captured_currentness_retires_after_success(self):
  state,wire,ports=self.fixture();original=ports['fetch_page'];captured=[]
  async def capture(a,b,c):captured.append(c);return await original(a,b,c)
  ports['fetch_page']=capture;await MarketDispatcher(**ports).dispatch(self.peer,wire)
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await captured[0]()
 async def test_native_failure_is_sanitized(self):
  state,wire,ports=self.fixture()
  async def fail(*args):raise RuntimeError('synthetic-private-provider-detail')
  ports['admit']=fail
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await MarketDispatcher(**ports).dispatch(self.peer,wire)
 async def test_canceled_unsettled_work_holds_capacity_and_cannot_fetch(self):
  state,wire,ports=self.fixture();release=asyncio.Event();entered=0;ready=asyncio.Event();original=ports['admit']
  async def stubborn(*args):
   nonlocal entered
   entered+=1
   if entered==32:ready.set()
   try:await release.wait()
   except asyncio.CancelledError:await release.wait()
   return await original(*args)
  ports['admit']=stubborn;broker=MarketDispatcher(**ports)
  tasks=[asyncio.create_task(broker.dispatch(self.peer,wire)) for _ in range(32)]
  try:
   await asyncio.wait_for(ready.wait(),2)
   for task in tasks:task.cancel()
   await asyncio.gather(*tasks,return_exceptions=True)
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await broker.dispatch(self.peer,wire)
   self.assertEqual(entered,32);self.assertEqual(state['fetch'],0)
  finally:
   release.set();await asyncio.gather(*tasks,return_exceptions=True);await asyncio.gather(*tuple(broker._tasks),return_exceptions=True)
  self.assertEqual(state['fetch'],0)
  ports['admit']=original;self.assertEqual(await MarketDispatcher(**ports).dispatch(self.peer,wire),response(wire))
 async def test_closed_dispatch_never_admits(self):
  state,wire,ports=self.fixture();broker=MarketDispatcher(**ports)
  broker.close();broker.close()
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):
   await broker.dispatch(self.peer,wire)
  self.assertEqual(state['admit'],0);self.assertEqual(state['fetch'],0)
 async def test_canceled_final_check_retains_slot_until_settlement(self):
  state,wire,ports=self.fixture();entered=asyncio.Event();release=asyncio.Event();canceled=asyncio.Event()
  async def current(*args):
   state['current']+=1
   if state['current']==4:
    entered.set()
    try:await release.wait()
    except asyncio.CancelledError:canceled.set();await release.wait()
   return True
  ports['current']=current;broker=MarketDispatcher(**ports)
  caller=asyncio.create_task(broker.dispatch(self.peer,wire))
  try:
   await asyncio.wait_for(entered.wait(),1);caller.cancel()
   outcome=(await asyncio.gather(caller,return_exceptions=True))[0]
   self.assertIsInstance(outcome,asyncio.CancelledError)
   await asyncio.wait_for(canceled.wait(),1)
   self.assertEqual(len(broker._tasks),1)
  finally:
   release.set();await asyncio.gather(caller,return_exceptions=True)
   await asyncio.gather(*tuple(broker._tasks),return_exceptions=True)
  self.assertEqual(len(broker._tasks),0)
 async def test_final_check_expiry_withholds_response(self):
  state,wire,ports=self.fixture()
  async def current(*args):
   state['current']+=1
   if state['current']==4:state['wall']=104000
   return True
  ports['current']=current
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):
   await MarketDispatcher(**ports).dispatch(self.peer,wire)
 async def test_close_cancels_stubborn_fetch_but_retains_capacity_until_settled(self):
  state,wire,ports=self.fixture();entered=asyncio.Event();canceled=asyncio.Event();release=asyncio.Event()
  async def fetch(*args):
   entered.set()
   try:await release.wait()
   except asyncio.CancelledError:canceled.set();await release.wait()
   return response(wire)
  ports['fetch_page']=fetch;broker=MarketDispatcher(**ports)
  caller=asyncio.create_task(broker.dispatch(self.peer,wire))
  try:
   await asyncio.wait_for(entered.wait(),1);broker.close()
   await asyncio.wait_for(canceled.wait(),1)
   self.assertEqual(len(broker._tasks),1)
   with self.assertRaises(ValueError):await broker.dispatch(self.peer,wire)
  finally:
   release.set();outcome=(await asyncio.gather(caller,return_exceptions=True))[0]
   await asyncio.gather(*tuple(broker._tasks),return_exceptions=True)
  self.assertIsInstance(outcome,ValueError);self.assertEqual(len(broker._tasks),0)
 async def test_close_from_currentness_callback_withholds_response_without_self_cancel(self):
  state,wire,ports=self.fixture();checks=0
  async def current(*args):
   nonlocal checks
   checks+=1
   if checks==2:broker.close()
   return True
  ports['current']=current;broker=MarketDispatcher(**ports)
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):
   await broker.dispatch(self.peer,wire)
  self.assertTrue(broker._closed)
if __name__=='__main__':unittest.main(verbosity=2)
