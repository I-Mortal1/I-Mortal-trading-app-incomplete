"""I_Mortal inert connection-inspector clock binding fixtures."""
import unittest
from inspection_fixture import connection_inspector
from imortal_custody.common import CustodyDenied

class Tests(unittest.TestCase):
    def test_clock_cannot_replace_its_callback(self):
        inspector=connection_inspector(lambda:1000)
        def clock():inspector.clock=lambda:1000;return 1000
        inspector.clock=clock
        with self.assertRaises(CustodyDenied):inspector.now()
        self.assertEqual(inspector._last,-1)
    def test_clock_cannot_install_active_lock(self):
        inspector=connection_inspector(lambda:1000);calls=[]
        class ActiveLock:
            def __enter__(self):calls.append('enter')
            def __exit__(self,*args):pass
        def clock():inspector._time_lock=ActiveLock();return 1000
        inspector.clock=clock
        with self.assertRaises(CustodyDenied):inspector.now()
        self.assertEqual(calls,[]);self.assertEqual(inspector._last,-1)
    def test_unchanged_clock_callback_runs_outside_lock(self):
        inspector=connection_inspector(lambda:1000);calls=[]
        def clock():
            acquired=inspector._time_lock.acquire(False);calls.append(acquired)
            if acquired:inspector._time_lock.release()
            return 1000
        inspector.clock=clock
        self.assertEqual(inspector.now(),1000);self.assertEqual(calls,[True])

if __name__=='__main__':unittest.main()
