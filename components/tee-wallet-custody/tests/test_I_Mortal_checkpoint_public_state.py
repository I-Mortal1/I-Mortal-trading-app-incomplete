"""I_Mortal public checkpoint shape checks, no signing/real storage/network."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.checkpoint import head,CheckpointStore
class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class Poison:
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError()
            def __eq__(self,other):seen.append('eq');raise AssertionError()
        self.poison=Poison()
    def test_head_active_value_rejected_without_equality(self):
        with self.assertRaises(CustodyDenied):head({'sequence':1,'head':self.poison})
        self.assertEqual(self.touched,[])
    def test_head_unknown_fields_and_invalid_types_rejected(self):
        for value in ({'sequence':True,'head':'a'*64},{'sequence':-1,'head':'a'*64},{'sequence':0,'head':'a'*64,'accepted':True}):
            with self.assertRaises(CustodyDenied):head(value)
    def test_plain_checkpoint_detached(self):
        original={'sequence':0,'head':'a'*64};out=head(original);original['head']='b'*64
        self.assertEqual(out,{'sequence':0,'head':'a'*64})
    def store(self,row,witness_value):
        class Database:
            def execute(self,*args):return self
            def fetchone(self):return row
        class Witness:
            def read(self,*args):return witness_value
        s=object.__new__(CheckpointStore);s.db=Database();s.witness=Witness();return s
    def test_active_witness_result_rejected_before_comparison(self):
        s=self.store((0,'a'*64),self.poison)
        with self.assertRaises(CustodyDenied):s._read('b'*64)
        self.assertEqual(self.touched,[])
    def test_active_nested_witness_head_rejected(self):
        s=self.store((0,'a'*64),{'sequence':0,'head':self.poison})
        with self.assertRaises(CustodyDenied):s._read('b'*64)
        self.assertEqual(self.touched,[])
    def test_invalid_stored_sequence_rejected(self):
        s=self.store((-1,'a'*64),{'sequence':-1,'head':'a'*64})
        with self.assertRaises(CustodyDenied):s._read('b'*64)
    def test_exact_matching_witness_preserves_read(self):
        s=self.store((1,'a'*64),{'sequence':1,'head':'a'*64})
        self.assertEqual(s._read('b'*64),{'sequence':1,'head':'a'*64})
    def test_mismatched_witness_denied(self):
        s=self.store((1,'a'*64),{'sequence':2,'head':'c'*64})
        with self.assertRaises(CustodyDenied):s._read('b'*64)
if __name__=='__main__':unittest.main()
