"""I_Mortal isolated transaction reviewer clock checks; no review/signing call."""
import threading,unittest
from imortal_custody.inspection_worker import ProtectedTransactionInspector

class Tests(unittest.TestCase):
    def inspector(self):
        value=object.__new__(ProtectedTransactionInspector)
        value.clock=lambda:1000;value.last=-1;value._time_lock=threading.Lock()
        return value
    def test_clock_cannot_replace_itself(self):
        value=self.inspector()
        def clock():value.clock=lambda:1000;return 1000
        value.clock=clock
        with self.assertRaises(ValueError):value.now()
        self.assertEqual(value.last,-1)
    def test_clock_cannot_install_active_lock(self):
        value=self.inspector();calls=[]
        class ActiveLock:
            def __enter__(self):calls.append('enter')
            def __exit__(self,*args):pass
        def clock():value._time_lock=ActiveLock();return 1000
        value.clock=clock
        with self.assertRaises(ValueError):value.now()
        self.assertEqual(calls,[]);self.assertEqual(value.last,-1)
    def test_valid_clock_preserves_watermark(self):
        value=self.inspector();self.assertEqual(value.now(),1000);self.assertEqual(value.last,1000)

if __name__=='__main__':unittest.main()
