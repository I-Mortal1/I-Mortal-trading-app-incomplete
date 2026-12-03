"""I_Mortal key-free backup metadata handling; no filesystem access."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.record_snapshots import VerifiedRecordSnapshots as Snapshots
class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class Poison:
            def __getattr__(self,name):seen.append(name);raise AssertionError()
            def __fspath__(self):seen.append('path');raise AssertionError()
            def __eq__(self,other):seen.append('eq');raise AssertionError()
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError()
        self.poison=Poison()
    def test_active_destination_rejected_before_path_or_journal(self):
        with self.assertRaises(CustodyDenied):Snapshots.describe(self.poison,destination=self.poison)
        self.assertEqual(self.touched,[])
    def test_active_action_rejected_before_comparison(self):
        with self.assertRaises(CustodyDenied):Snapshots.describe(self.poison,destination=self.poison,action=self.poison)
        self.assertEqual(self.touched,[])
    def test_active_plan_rejected_before_authority(self):
        with self.assertRaises(CustodyDenied):Snapshots.create(self.poison,self.poison,'public-path',challenge={},root_receipt={})
        self.assertEqual(self.touched,[])
    def test_active_root_receipt_rejected_before_authority(self):
        with self.assertRaises(CustodyDenied):Snapshots.create(self.poison,{},'public-path',challenge={},root_receipt=self.poison)
        self.assertEqual(self.touched,[])
    def test_active_destination_create_rejected_before_authority(self):
        with self.assertRaises(CustodyDenied):Snapshots.create(self.poison,{},self.poison,challenge={},root_receipt={})
        self.assertEqual(self.touched,[])
if __name__=='__main__':unittest.main()
