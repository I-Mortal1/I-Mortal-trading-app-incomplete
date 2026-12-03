"""I_Mortal public consistency fixtures; no signing, database, keys or mail."""
import unittest
from recovery_quota_receipt import REFS,check_public_quota_receipt
from imortal_custody.common import canonical,CustodyDenied

class Tests(unittest.TestCase):
    def setUp(self):
        self.expected={name:format(i+1,'064x')for i,name in enumerate(REFS)}
        self.receipt=dict(protocol='imortal-recovery-mail-quota-commit-v1',**self.expected,
            committed=True,affected=1,sequence=20,observed_at=1000,issued_at=1001,expires_at=1016)
    def check(self,wire=None,**kw):
        args=dict(expected=self.expected,minimum_sequence=20,now=1002);args.update(kw)
        return check_public_quota_receipt(canonical(self.receipt)if wire is None else wire,**args)
    def test_consistent_public_receipt_returns_no_authority(self):self.assertIsNone(self.check())
    def test_every_binding_substitution_is_denied(self):
        for name in REFS:
            saved=self.receipt[name];self.receipt[name]='f'*64
            with self.assertRaises(CustodyDenied):self.check()
            self.receipt[name]=saved
    def test_restored_sequence_below_external_minimum_denied(self):
        with self.assertRaises(CustodyDenied):self.check(minimum_sequence=21)
    def test_expired_future_and_stale_receipts_denied(self):
        for now in (999,1016,1017):
            with self.assertRaises(CustodyDenied):self.check(now=now)
        self.receipt.update(observed_at=980)
        with self.assertRaises(CustodyDenied):self.check()
    def test_ambiguous_wire_and_extra_fields_denied(self):
        for wire in (b' '+canonical(self.receipt),b'{"protocol":"a","protocol":"b"}',b'[]',b'x'*4097):
            with self.assertRaises(CustodyDenied):self.check(wire)
        self.receipt['extra']='no'
        with self.assertRaises(CustodyDenied):self.check()
    def test_booleans_cannot_replace_numeric_facts(self):
        for field in ('affected','sequence','observed_at','issued_at','expires_at'):
            old=self.receipt[field];self.receipt[field]=True
            with self.assertRaises(CustodyDenied):self.check()
            self.receipt[field]=old
    def test_active_expected_metadata_is_rejected_without_hooks(self):
        calls=[]
        class ActiveText(str):
            def __eq__(self,other):calls.append('equality');return True
            def __deepcopy__(self,memo):calls.append('copy');return self
        expected=dict(self.expected);expected['writer_epoch']=ActiveText(expected['writer_epoch'])
        with self.assertRaises(CustodyDenied):self.check(expected=expected)
        self.assertEqual(calls,[])

if __name__=='__main__':unittest.main()
