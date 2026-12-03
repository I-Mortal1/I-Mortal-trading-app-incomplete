"""I_Mortal CEX auth denial; no real credentials, signatures or connections."""
from pathlib import Path
from types import SimpleNamespace
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.binance_permissions import BinancePermissionCredentials
from imortal_custody.lbank_permissions import LbankPermissionCredentials
from imortal_custody.coinbase_permissions import ProtectedCoinbaseSigner,CoinbasePermissionCredentials
from imortal_custody.permission_composition import PermissionCredentialRouter
from imortal_custody.https_egress import PinnedHttpsJsonTransport
class Untouched:
    def __getattribute__(self,name):raise AssertionError('caller/provider accessed: '+name)
class CexAuthJit(unittest.TestCase):
    def deny(self,fn,*args,**kwargs):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):fn(Untouched(),*args,**kwargs)
    def test_binance_before_secret_read_or_mac(self):self.deny(BinancePermissionCredentials.signed_query_for,Untouched(),Untouched(),authorize=Untouched())
    def test_lbank_before_secret_read_nonce_or_mac(self):self.deny(LbankPermissionCredentials.signed_form_for,Untouched(),Untouched(),authorize=Untouched())
    def test_coinbase_before_jwt_signing_provider(self):self.deny(ProtectedCoinbaseSigner.sign,Untouched(),Untouched(),Untouched(),authorize=Untouched())
    def test_coinbase_headers_before_record_read(self):self.deny(CoinbasePermissionCredentials.headers_for,Untouched(),authorize=Untouched())
    def test_router_query_before_adapter(self):self.deny(PermissionCredentialRouter.signed_query_for,Untouched(),Untouched(),authorize=Untouched())
    def test_router_form_before_adapter(self):self.deny(PermissionCredentialRouter.signed_form_for,Untouched(),Untouched(),authorize=Untouched())
    def test_router_headers_before_adapter(self):self.deny(PermissionCredentialRouter.headers_for,Untouched(),authorize=Untouched())
    def test_credentialed_egress_before_slots_credentials_or_socket(self):
        class Transport:
            def _scope(self,request,payload):return SimpleNamespace(credential_headers=frozenset({'authorization'})),b'','/'
            def __getattr__(self,name):raise AssertionError('transport accessed: '+name)
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            PinnedHttpsJsonTransport.exchange(Transport(),{'jit_accepted':True},{},authorize=Untouched())
    def test_public_egress_still_reaches_existing_slot_boundary(self):
        calls=[]
        class StopBeforeNetwork:
            def acquire(self,**kwargs):calls.append('public-slot');return False
        class Transport:
            slots=StopBeforeNetwork()
            def _scope(self,request,payload):return SimpleNamespace(credential_headers=frozenset()),b'','/'
        with self.assertRaisesRegex(CustodyDenied,'EGRESS_UNAVAILABLE'):
            PinnedHttpsJsonTransport.exchange(Transport(),{},{},authorize=lambda:True)
        self.assertEqual(calls,['public-slot'])
if __name__=='__main__':unittest.main(verbosity=2)
