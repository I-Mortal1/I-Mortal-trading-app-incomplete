"""I_Mortal public inspection resource rebinding fixtures; no keys or network."""
import threading,unittest
from unittest.mock import patch
import test_model_inspection_port as fixture
from imortal_custody.common import CustodyDenied
from imortal_custody.model_inspection_port import ModelInspectionPort

class Tests(unittest.TestCase):
    def case(self):case=fixture.PortTests();case.setUp();return case
    def test_authorizer_cannot_replace_local_capacity(self):
        case=self.case();original=case.port._slots;replacement=threading.BoundedSemaphore(1)
        def authorize():object.__setattr__(case.port,'_slots',replacement);return dict(case.subject)
        with self.assertRaises(CustodyDenied):case.run_port(authorize)
        self.assertEqual(case.seen,set())
        self.assertTrue(original.acquire(False));original.release()
        self.assertTrue(replacement.acquire(False));replacement.release()
    def test_authorizer_cannot_replace_process_capacity(self):
        case=self.case();original=threading.BoundedSemaphore(1);replacement=threading.BoundedSemaphore(1)
        def authorize():ModelInspectionPort._process_slots=replacement;return dict(case.subject)
        with patch.object(ModelInspectionPort,'_process_slots',original):
            with self.assertRaises(CustodyDenied):case.run_port(authorize)
        self.assertEqual(case.seen,set())
        self.assertTrue(original.acquire(False));original.release()
        self.assertTrue(replacement.acquire(False));replacement.release()
    def test_clock_cannot_install_active_lock(self):
        case=self.case();calls=[]
        class ActiveLock:
            def __enter__(self):calls.append('lock')
            def __exit__(self,*args):pass
        def clock():object.__setattr__(case.port,'_time_lock',ActiveLock());return 1000
        object.__setattr__(case.port,'clock',clock)
        with self.assertRaises(CustodyDenied):case.run_port()
        self.assertEqual(calls,[]);self.assertEqual(case.seen,set())

if __name__=='__main__':unittest.main()
