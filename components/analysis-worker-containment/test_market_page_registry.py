"""I_Mortal public registry software fixtures; no network, keys or processes."""
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from market_page_registry import MarketPageRegistry,MarketPagePublication
class Tests(unittest.TestCase):
 def setUp(self):
  self.tick=100;self.registry=MarketPageRegistry(monotonic=lambda:self.tick)
  self.scope=dict(account_id='account-a',catalog_id='uniswap-base',snapshot_id='snapshot-a',epoch_id='epoch-a')
 def start(self,**changes):return self.registry.start(**{**self.scope,'cursor':b'provider-cursor-one','now_ms':100000,'expires_ms':150000,**changes})
 def reserve(self,token,**changes):return self.registry.reserve(token,**{**self.scope,'request_id':'a'*32,'now_ms':100001,**changes})
 def test_roundtrip_hides_cursor_and_rotates_reference(self):
  first=self.start();self.assertNotIn('provider',first);lease=self.reserve(first)
  self.assertEqual(self.registry.cursor_for(lease,now_ms=100002),b'provider-cursor-one')
  self.assertNotIn('cursor-one',repr(lease));self.assertNotIn('cursor-one',repr(self.registry))
  second=self.registry.finish(lease,next_cursor=b'provider-cursor-two',now_ms=100003);self.assertNotEqual(first,second)
  next_lease=self.reserve(second,request_id='b'*32,now_ms=100004)
  self.assertEqual(self.registry.finish(next_lease,next_cursor=b'',now_ms=100005),'')
  with self.assertRaises(ValueError):self.registry.cursor_for(next_lease,now_ms=100006)
 def test_foreign_scope_cannot_consume_owner_reference(self):
  token=self.start()
  for field in self.scope:
   with self.assertRaises(ValueError):self.reserve(token,**{field:'other'})
  self.assertIsNotNone(self.reserve(token))
 def test_reference_replay_cannot_create_second_lease(self):
  token=self.start();lease=self.reserve(token)
  with self.assertRaises(ValueError):self.reserve(token,request_id='b'*32)
  self.assertEqual(self.registry.cursor_for(lease,now_ms=100002),b'provider-cursor-one')
 def test_duplicate_request_id_is_terminal(self):
  lease=self.reserve(self.start());token=self.registry.finish(lease,next_cursor=b'two',now_ms=100002)
  with self.assertRaises(ValueError):self.reserve(token)
  with self.assertRaises(ValueError):self.reserve(token,request_id='b'*32)
 def test_cycle_and_failed_finish_retire_state(self):
  lease=self.reserve(self.start())
  with self.assertRaises(ValueError):self.registry.finish(lease,next_cursor=b'provider-cursor-one',now_ms=100002)
  with self.assertRaises(ValueError):self.registry.cursor_for(lease,now_ms=100003)
 def test_abort_is_terminal_and_idempotent(self):
  lease=self.reserve(self.start());self.registry.abort(lease);self.registry.abort(lease)
  with self.assertRaises(ValueError):self.registry.cursor_for(lease,now_ms=100002)
 def test_wall_expiry_and_frozen_wall_elapsed_expiry(self):
  token=self.start()
  with self.assertRaises(ValueError):self.reserve(token,now_ms=150000)
  token=self.start(now_ms=150000,expires_ms=200000);self.tick=150
  with self.assertRaises(ValueError):self.reserve(token,now_ms=150000)
 def test_clock_rollback_closes_all_references(self):
  token=self.start()
  with self.assertRaises(ValueError):self.reserve(token,now_ms=99999)
  with self.assertRaises(ValueError):self.reserve(token,now_ms=100001)
 def test_invalid_elapsed_clock_closes_registry(self):
  for value in [float('nan'),float('inf'),-1,99]:
   self.setUp();token=self.start();self.tick=value
   with self.assertRaises(ValueError):self.reserve(token)
   self.tick=100
   with self.assertRaises(ValueError):self.reserve(token)
 def test_registry_and_cursor_bounds(self):
  for cursor in ['',b'',b'x'*2049,{}]:
   with self.assertRaises(ValueError):self.start(cursor=cursor)
  for _ in range(256):self.start()
  with self.assertRaises(ValueError):self.start()
  self.registry.close()
  with self.assertRaises(ValueError):self.start()
 def test_restart_and_forged_lease_cannot_resolve(self):
  token=self.start();other=MarketPageRegistry(monotonic=lambda:self.tick)
  with self.assertRaises(ValueError):other.reserve(token,**self.scope,request_id='a'*32,now_ms=100001)
  with self.assertRaises(ValueError):self.registry.cursor_for(object(),now_ms=100001)
 def test_page_limit_allows_100_pages_only_when_terminal(self):
  token=self.start()
  for page in range(2,101):
   lease=self.reserve(token,request_id=f'{page:032x}',now_ms=100000)
   token=self.registry.finish(lease,next_cursor=b'' if page==100 else str(page).encode(),now_ms=100000)
  self.assertEqual(token,'')
 def test_nonterminal_page_100_retires_traversal(self):
  token=self.start()
  for page in range(2,100):
   lease=self.reserve(token,request_id=f'{page:032x}',now_ms=100000);token=self.registry.finish(lease,next_cursor=str(page).encode(),now_ms=100000)
  lease=self.reserve(token,request_id='f'*32,now_ms=100000)
  with self.assertRaises(ValueError):self.registry.finish(lease,next_cursor=b'one-too-many',now_ms=100000)
  with self.assertRaises(ValueError):self.registry.cursor_for(lease,now_ms=100000)
 def test_staged_abort_retires_reference(self):
  token=self.start();publication=MarketPagePublication(self.registry,b'public',token)
  self.assertNotIn(token,repr(publication));publication.abort();publication.abort()
  with self.assertRaises(ValueError):publication.commit(now_ms=100001)
  with self.assertRaises(ValueError):self.reserve(token)
 def test_staged_commit_once_keeps_published_reference(self):
  token=self.start();publication=MarketPagePublication(self.registry,b'public',token)
  self.assertEqual(publication.commit(now_ms=100001),b'public');publication.abort()
  with self.assertRaises(ValueError):publication.commit(now_ms=100001)
  self.assertIsNotNone(self.reserve(token))
 def test_expired_publication_cannot_commit(self):
  token=self.start();publication=MarketPagePublication(self.registry,b'public',token);self.tick=151
  with self.assertRaises(ValueError):publication.commit(now_ms=100000)
  self.assertEqual(len(self.registry._records),0)
 def test_oversized_staged_response_retires_owned_reference(self):
  token=self.start()
  with self.assertRaises(ValueError):MarketPagePublication(self.registry,b'x'*65537,token)
  with self.assertRaises(ValueError):self.reserve(token)
if __name__=='__main__':unittest.main(verbosity=2)
