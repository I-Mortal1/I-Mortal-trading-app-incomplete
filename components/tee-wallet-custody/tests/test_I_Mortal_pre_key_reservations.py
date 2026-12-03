"""I_Mortal in-memory PRE-KEY fixtures; not durable/native admission evidence."""
import json,sys,threading,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from imortal_custody.common import CustodyDenied
from imortal_custody.treasury_pre_key_reservations import TreasuryPreKeyEventReservationLedger
from imortal_custody.treasury_jit_reservations import TreasuryJitReservationLedger
from test_I_Mortal_treasury_jit_reservations import FixtureJournal
import test_I_Mortal_pre_key_event as event_fixture

class Tests(unittest.TestCase):
    def setUp(self):
        self.journal=FixtureJournal();self.value=event_fixture.Tests().sample()
        self.ledger=TreasuryPreKeyEventReservationLedger(journal=self.journal,clock=lambda:self.journal.now)
    def reserve(self,v=None):return self.ledger.reserve(json.dumps(self.value if v is None else v).encode())
    def test_reserve_returns_no_handle_and_restart_cannot_retry(self):
        self.assertIsNone(self.reserve())
        self.ledger=TreasuryPreKeyEventReservationLedger(journal=self.journal,clock=lambda:1001)
        with self.assertRaises(CustodyDenied):self.reserve()
        self.assertEqual(len(self.journal.state),1)
    def test_same_event_new_nonce_cannot_reserve_second_key_generation(self):
        self.reserve()
        with self.assertRaises(CustodyDenied):self.reserve({**self.value,'nonce':'a'*64})
        self.assertEqual(len(self.journal.state),1)
    def test_same_nonce_new_event_or_scope_cannot_rebind(self):
        self.reserve()
        for field,value in (('event_id','a'*64),('role','agent_trade'),('device','other-device')):
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.reserve({**self.value,field:value})
    def test_fresh_event_and_nonce_and_other_tenant_remain_usable(self):
        self.reserve();self.reserve({**self.value,'nonce':'a'*64,'event_id':'b'*64})
        self.reserve({**self.value,'tenant':'other-tenant'})
        self.assertEqual(len(self.journal.state),3)
    def test_uncertain_append_never_refunds_event(self):
        self.journal.uncertain=True
        with self.assertRaises(CustodyDenied):self.reserve()
        self.journal.uncertain=False
        with self.assertRaises(CustodyDenied):self.reserve({**self.value,'nonce':'a'*64})
        self.assertEqual(len(self.journal.state),1)
    def test_missing_independent_readback_denies_without_refund(self):
        original=self.journal._current
        self.journal._current=lambda:None
        with self.assertRaises(CustodyDenied):self.reserve()
        self.journal._current=original
        with self.assertRaises(CustodyDenied):self.reserve()
    def test_final_reservation_stream_cannot_be_mixed(self):
        self.reserve()
        value={k:v for k,v in self.value.items() if k not in ('event_id','original_device_identity_digest')}
        value.update(protocol='imortal-treasury-jit-intent-v1',immutable_key_version='f'*64,nonce='b'*64)
        with self.assertRaises(CustodyDenied):
            TreasuryJitReservationLedger(journal=self.journal,clock=lambda:1001).reserve(json.dumps(value).encode())
        self.assertEqual(len(self.journal.state),1)
    def test_malformed_expired_and_caller_flags_never_append(self):
        for raw in (b'{}',json.dumps({**self.value,'approved':True}).encode()):
            with self.assertRaises(CustodyDenied):self.ledger.reserve(raw)
        self.journal.now=1060
        with self.assertRaises(CustodyDenied):self.reserve()
        self.assertEqual(self.journal.state,{})
    def test_duplicate_event_projection_and_active_values_deny(self):
        self.reserve();entry=next(iter(self.journal.state.values()))
        self.journal.state['f'*64]={**entry,'request_id':'f'*64}
        with self.assertRaises(CustodyDenied):self.reserve({**self.value,'nonce':'a'*64,'event_id':'b'*64})
        self.setUp();self.reserve();entry=next(iter(self.journal.state.values()));touched=[]
        class Active:
            def __eq__(self,other):touched.append(True);raise AssertionError('must not compare')
            def __hash__(self):touched.append(True);raise AssertionError('must not hash')
        entry['event_ref']=Active()
        with self.assertRaises(CustodyDenied):self.reserve({**self.value,'nonce':'a'*64,'event_id':'b'*64})
        self.assertEqual(touched,[])
    def test_concurrent_same_event_different_nonces_has_one_winner(self):
        barrier=threading.Barrier(8);results=[];lock=threading.Lock()
        def work(index):
            try:
                barrier.wait(timeout=3);self.reserve({**self.value,'nonce':format(index+10,'064x')});result='reserved'
            except CustodyDenied:result='denied'
            except Exception:result='unexpected'
            with lock:results.append(result)
        threads=[threading.Thread(target=work,args=(i,)) for i in range(8)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(timeout=4);self.assertFalse(thread.is_alive())
        self.assertEqual(results.count('reserved'),1);self.assertEqual(results.count('denied'),7)

if __name__=='__main__':unittest.main()
