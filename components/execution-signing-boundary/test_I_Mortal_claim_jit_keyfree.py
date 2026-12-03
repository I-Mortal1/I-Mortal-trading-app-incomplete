"""I_Mortal signing claim denial before state/transport/input access."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tee-wallet-custody'))
from imortal_custody.common import CustodyDenied
from signed_claims import SignedExecutionClaimClient

class Untouched:
    def __getattribute__(self,name):raise AssertionError('claim input inspected')

class Tests(unittest.TestCase):
    def test_unaccepted_claim_denies_before_all_properties(self):
        with self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            SignedExecutionClaimClient.__call__(Untouched(),Untouched(),Untouched(),Untouched(),Untouched())
    def test_claim_denies_before_invoker_or_reservation(self):
        calls=[];obj=object.__new__(SignedExecutionClaimClient)
        def unexpected(*args):calls.append('claim');raise AssertionError('claim callback reached')
        obj._invoke=unexpected
        with self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            obj('public-account','public-fingerprint',{'jit_accepted':True},b'public')
        self.assertEqual(calls,[])

if __name__=='__main__':unittest.main(verbosity=2)
