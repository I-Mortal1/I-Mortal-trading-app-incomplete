"""I_Mortal public notice metadata guards; no authority, storage or mail I/O."""
import sys,unittest
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tee-wallet-custody')]
from imortal_custody.common import CustodyDenied
from recovery_notifications import _event,_binding,ProtectedRecoveryNoticeOutbox

class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class ActiveText(str):
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError('PUBLIC COPY HOOK')
            def __hash__(self):seen.append('hash');raise AssertionError('PUBLIC HASH HOOK')
        class ActiveClock:
            def __ge__(self,other):seen.append('compare');raise AssertionError('PUBLIC CLOCK HOOK')
        self.text=ActiveText;self.clock=ActiveClock
        self.event=dict(account_ref='1'*64,registration_ref='2'*64,recovery_ref='3'*64,
          event_ref='4'*64,kind='recovery-requested',committed_at=1000,ready_at=2000,
          account_commit_ref='5'*64,wallet_finality_ref='0'*64,wallet_frozen=True)
        self.subject=dict(account_ref='1'*64,device_ref='2'*64,session_ref='3'*64,grant_ref='4'*64)
    def test_valid_event_and_binding_remain_detached(self):
        before=_event(self.event,1001);self.event['ready_at']=3000
        self.assertEqual(before['ready_at'],2000)
        binding={'binding_digest':'6'*64,'revision':1};saved=_binding(binding);binding['revision']=2
        self.assertEqual(saved['revision'],1)
    def test_event_reference_cannot_invoke_copy_hook(self):
        self.event['account_ref']=self.text('1'*64)
        with self.assertRaises((ValueError,CustodyDenied)):_event(self.event,1001)
        self.assertEqual(self.touched,[])
    def test_kind_cannot_invoke_hash_hook(self):
        self.event['kind']=self.text('recovery-requested')
        with self.assertRaises((ValueError,CustodyDenied)):_event(self.event,1001)
        self.assertEqual(self.touched,[])
    def test_binding_reference_cannot_invoke_copy_hook(self):
        with self.assertRaises((ValueError,CustodyDenied)):_binding({'binding_digest':self.text('6'*64),'revision':1})
        self.assertEqual(self.touched,[])
    def test_clock_object_never_executes_comparison(self):
        with self.assertRaises((ValueError,CustodyDenied)):_event(self.event,self.clock())
        self.assertEqual(self.touched,[])
    def test_describe_rejects_custom_subject_before_copy(self):
        self.subject['account_ref']=self.text('1'*64)
        with self.assertRaises(CustodyDenied):
            ProtectedRecoveryNoticeOutbox.describe(subject=self.subject,event_ref='4'*64,action='enqueue',intent_ref='7'*64)
        self.assertEqual(self.touched,[])
    def test_invalid_plan_never_reaches_authority(self):
        calls=[]
        class Authority:
            def consume(self,*args,**kwargs):calls.append(True);raise AssertionError('AUTHORITY MUST NOT RUN')
        service=object.__new__(ProtectedRecoveryNoticeOutbox);service.authority=Authority()
        plan=ProtectedRecoveryNoticeOutbox.describe(subject=self.subject,event_ref='4'*64,action='enqueue',intent_ref='7'*64)
        plan['subject']['account_ref']=self.text('1'*64)
        with self.assertRaises(CustodyDenied):service.apply(plan=plan,challenge=None,root_receipt=None)
        self.assertEqual(self.touched,[]);self.assertEqual(calls,[])
    def test_invalid_time_and_binding_revision_deny(self):
        for now in (True,-1,2**63):
            with self.assertRaises((ValueError,CustodyDenied)):_event(self.event,now)
        for revision in (True,0,2**63):
            with self.assertRaises((ValueError,CustodyDenied)):_binding({'binding_digest':'6'*64,'revision':revision})
    def test_completion_deadline_and_wallet_finality_are_preserved(self):
        for kind in ('account-recovered','wallet-recovered'):
            self.event.update(kind=kind,ready_at=0)
            with self.assertRaises((ValueError,CustodyDenied)):_event(self.event,1001)
        self.event.update(kind='wallet-recovered',ready_at=1000)
        with self.assertRaises((ValueError,CustodyDenied)):_event(self.event,1001)
        self.event['wallet_finality_ref']='8'*64
        self.assertEqual(_event(self.event,1001)['kind'],'wallet-recovered')

if __name__=='__main__':unittest.main()
