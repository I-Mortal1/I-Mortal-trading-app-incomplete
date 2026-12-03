"""I_Mortal composition fixtures: no native identity/network acceptance."""
import asyncio,hashlib,json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_dispatch import MarketDispatcher,MarketAdmission
from market_page_registry import MarketPageRegistry
from market_registry_transport import RegistryMarketFetch,MarketPageScope,NativePublicPage

def encode(value):return json.dumps(value,separators=(',',':')).encode()
def request(index,token=''):return encode(dict(protocol='imortal-public-market-request-v1',request_id=f'{index:032x}',operation='market-page',catalog_id='uniswap-base',page_token=token))
class Tests(unittest.IsolatedAsyncioTestCase):
 def setUp(self):
  self.state=dict(account='account-a',epoch='epoch-a',snapshot='snapshot-a',allowed=True,fetches=0,wall=100000,tick=100)
  self.registry=MarketPageRegistry(monotonic=lambda:self.state['tick']);self.peer=object();self.cursors=[]
  async def admit(peer,wire):
   self.assertIs(peer,self.peer);r=json.loads(wire)
   return MarketAdmission(self.state['account'],r['catalog_id'],r['request_id'],hashlib.sha256(wire).hexdigest(),self.state['wall']+4000,self.state['snapshot'] if r['page_token'] else None,self.state['epoch'])
  async def current(peer,grant):
   if self.registry._tokens and self.state.get('revoke_at_publication'):self.state['allowed']=False
   if self.registry._tokens and self.state.get('wait_at_publication'):self.entered.set();await self.release.wait()
   return self.state['allowed']
  async def scope(grant):
   if self.state.get('change_epoch_in_scope'):self.state['epoch']='epoch-b'
   return MarketPageScope(grant.account_id,grant.catalog_id,self.state['snapshot'],self.state['epoch'],self.state['wall']+50000)
  async def transport(grant,scope,wire,cursor,check):
   self.state['fetches']+=1;self.cursors.append(cursor);await check()
   if self.state.get('wait'):self.entered.set();await self.release.wait()
   if self.state.get('revoke'):self.state['allowed']=False
   r=json.loads(wire);data=dict(protocol='imortal-public-market-response-v1',request_id=r['request_id'],catalog_id=r['catalog_id'],snapshot_id=scope.snapshot_id,status='available',markets=[dict(market_id='eth-usdc' if cursor is None else 'btc-usdc',base_asset_id='eth' if cursor is None else 'btc',quote_asset_id='usdc')],next_page_token='')
   if self.state.get('bad'):data['debug']='synthetic-private-provider-detail'
   if self.state.get('provider_token'):data['next_page_token']='provider-chosen-token'
   return NativePublicPage(encode(data),b'internal-provider-cursor' if cursor is None else b'')
  adapter=RegistryMarketFetch(registry=self.registry,scope_for=scope,transport=transport,wall_ms=lambda:self.state['wall'])
  self.dispatch=MarketDispatcher(admit=admit,current=current,fetch_page=adapter.fetch_page,wall_ms=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
 async def first(self):return json.loads(await self.dispatch.dispatch(self.peer,request(1)))['next_page_token']
 async def test_complete_two_pages_never_return_provider_cursor(self):
  token=await self.first();self.assertNotIn('provider',token)
  response=await self.dispatch.dispatch(self.peer,request(2,token));self.assertNotIn(b'internal-provider-cursor',response)
  self.assertEqual(json.loads(response)['next_page_token'],'');self.assertEqual(self.cursors,[None,b'internal-provider-cursor'])
 async def test_reference_replay_cannot_fetch_again(self):
  token=await self.first();await self.dispatch.dispatch(self.peer,request(2,token))
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await self.dispatch.dispatch(self.peer,request(3,token))
  self.assertEqual(self.state['fetches'],2)
 async def test_foreign_account_epoch_or_snapshot_cannot_fetch_cursor(self):
  for field in ['account','epoch','snapshot']:
   self.setUp();token=await self.first();self.state[field]='other'
   with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await self.dispatch.dispatch(self.peer,request(2,token))
   self.assertEqual(self.state['fetches'],1)
 async def test_revocation_during_transport_prevents_commit_and_replay(self):
  token=await self.first();self.state['revoke']=True
  with self.assertRaises(ValueError):await self.dispatch.dispatch(self.peer,request(2,token))
  self.state['allowed']=True;self.state['revoke']=False
  with self.assertRaises(ValueError):await self.dispatch.dispatch(self.peer,request(3,token))
  self.assertEqual(self.state['fetches'],2)
 async def test_invalid_provider_output_retires_reserved_reference(self):
  token=await self.first();self.state['bad']=True
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await self.dispatch.dispatch(self.peer,request(2,token))
  self.state['bad']=False
  with self.assertRaises(ValueError):await self.dispatch.dispatch(self.peer,request(3,token))
  self.assertEqual(self.state['fetches'],2)
 async def test_provider_cannot_choose_public_page_reference(self):
  self.state['provider_token']=True
  with self.assertRaises(ValueError):await self.first()
 async def test_cancellation_aborts_consumed_reference(self):
  token=await self.first();self.state['wait']=True;self.entered=asyncio.Event();self.release=asyncio.Event()
  task=asyncio.create_task(self.dispatch.dispatch(self.peer,request(2,token)))
  await asyncio.wait_for(self.entered.wait(),2);task.cancel();await asyncio.gather(task,return_exceptions=True)
  await asyncio.gather(*tuple(self.dispatch._tasks),return_exceptions=True)
  self.state['wait']=False
  with self.assertRaises(ValueError):await self.dispatch.dispatch(self.peer,request(3,token))
  self.assertEqual(self.state['fetches'],2)
 async def test_expired_registry_reference_cannot_fetch(self):
  token=await self.first();self.state['tick']=151
  with self.assertRaises(ValueError):await self.dispatch.dispatch(self.peer,request(2,token))
  self.assertEqual(self.state['fetches'],1)
 async def test_final_revocation_retires_unpublished_next_reference(self):
  self.state['revoke_at_publication']=True
  with self.assertRaises(ValueError):await self.first()
  self.assertEqual(len(self.registry._tokens),0);self.assertEqual(len(self.registry._records),0)
 async def test_cancel_during_final_currentness_retires_unpublished_reference(self):
  self.state['wait_at_publication']=True;self.entered=asyncio.Event();self.release=asyncio.Event()
  task=asyncio.create_task(self.first());await asyncio.wait_for(self.entered.wait(),2)
  task.cancel();await asyncio.gather(task,return_exceptions=True)
  await asyncio.gather(*tuple(self.dispatch._tasks),return_exceptions=True)
  self.assertEqual(len(self.registry._tokens),0);self.assertEqual(len(self.registry._records),0)
 async def test_epoch_change_during_scope_resolution_cannot_rebind_admission(self):
  self.state['change_epoch_in_scope']=True
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):await self.first()
  self.assertEqual(self.state['fetches'],0);self.assertEqual(len(self.registry._records),0)
 async def test_revocation_at_caller_publication_retires_staged_reference(self):
  original=self.dispatch._current;staged_checks=0
  async def current(*args):
   nonlocal staged_checks
   if self.registry._tokens:
    staged_checks+=1
    if staged_checks==2:self.state['allowed']=False
   return await original(*args)
  self.dispatch._current=current
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_BROKER_REQUIRED$'):
   await self.first()
  self.assertEqual(staged_checks,2);self.assertEqual(self.state['fetches'],1)
  self.assertEqual(len(self.registry._tokens),0);self.assertEqual(len(self.registry._records),0)
 async def test_caller_publication_cancellation_aborts_reference_before_check_settles(self):
  original=self.dispatch._current;staged_checks=0
  entered=asyncio.Event();release=asyncio.Event();canceled=asyncio.Event()
  async def current(*args):
   nonlocal staged_checks
   if self.registry._tokens:
    staged_checks+=1
    if staged_checks==2:
     entered.set()
     try:await release.wait()
     except asyncio.CancelledError:canceled.set();await release.wait()
   return await original(*args)
  self.dispatch._current=current
  task=asyncio.create_task(self.first())
  try:
   await asyncio.wait_for(entered.wait(),2);task.cancel()
   outcome=(await asyncio.gather(task,return_exceptions=True))[0]
   self.assertIsInstance(outcome,asyncio.CancelledError)
   await asyncio.wait_for(canceled.wait(),2)
   self.assertEqual(len(self.registry._tokens),0);self.assertEqual(len(self.registry._records),0)
   self.assertEqual(len(self.dispatch._tasks),1)
  finally:
   release.set();await asyncio.gather(task,return_exceptions=True)
   await asyncio.gather(*tuple(self.dispatch._tasks),return_exceptions=True)
  self.assertEqual(len(self.dispatch._tasks),0)
if __name__=='__main__':unittest.main(verbosity=2)
