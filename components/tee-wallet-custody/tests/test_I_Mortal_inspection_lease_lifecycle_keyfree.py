"""I_Mortal public lease lifecycle fixtures; no keys, model launch or providers."""
import gc,unittest
import test_model_inspection_port as fixture
from inspection_fixture import connection_inspector
from imortal_custody.common import CustodyDenied

class Tests(unittest.TestCase):
    def test_completed_model_inspections_do_not_retain_leases(self):
        case=fixture.PortTests();case.setUp()
        for nonce in range(1,65):
            case.packet['nonce']=format(nonce,'064x')
            self.assertTrue(case.run_port()['accepted'])
        gc.collect()
        self.assertEqual(len(case.port.inspector._leases),0)
        self.assertEqual(len(case.seen),64)
    def test_expired_held_lease_denies_and_is_released_when_dropped(self):
        now=[1000];inspector=connection_inspector(lambda:now[0])
        scope=dict(subject_digest='1'*64,request_digest='2'*64,origin_digest='3'*64,challenge_digest='4'*64)
        lease=inspector.inspect(kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
        self.assertEqual(len(inspector._leases),1);now[0]=1030
        with self.assertRaises(CustodyDenied):inspector.revalidate(lease,kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
        del lease;gc.collect();self.assertEqual(len(inspector._leases),0)
    def test_failed_final_revalidation_does_not_retain_unreturned_lease(self):
        inspector=connection_inspector(lambda:1000);inspector.current=lambda *_:False
        scope=dict(subject_digest='1'*64,request_digest='2'*64,origin_digest='3'*64,challenge_digest='4'*64)
        with self.assertRaises(CustodyDenied):inspector.inspect(kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
        gc.collect();self.assertEqual(len(inspector._leases),0)

if __name__=='__main__':unittest.main()
