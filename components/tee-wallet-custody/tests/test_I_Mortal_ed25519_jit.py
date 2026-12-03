"""I_Mortal Ed25519 migration denial; no worker, key or network operations."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.tee_ed25519 import ProtectedEd25519Engine,TeeEd25519Vault
from imortal_custody.native_ed25519_process import NativeEd25519ProcessProvider
from imortal_custody.robinhood_signing import ProtectedRobinhoodSigning
class Untouched:
    def __getattribute__(self,name):raise AssertionError('provider or caller accessed: '+name)
class Ed25519Jit(unittest.TestCase):
    def test_engine_denies_before_reference_or_signing_callback(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ProtectedEd25519Engine.sign(Untouched(),Untouched(),Untouched(),{'jit_accepted':True},scope_protocol=Untouched(),authorize=Untouched())
    def test_vault_denies_before_record_load_or_root_reservation(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            TeeEd25519Vault.sign(Untouched(),'1'*64,Untouched(),{'jit_accepted':True})
    def test_native_worker_denies_before_channel_or_reference_access(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            NativeEd25519ProcessProvider.sign(Untouched(),{'jit_accepted':True},Untouched())
    def test_exchange_wrapper_denies_before_request_or_root_access(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ProtectedRobinhoodSigning.sign(Untouched(),request=Untouched(),challenge=Untouched(),root_receipt={'production_ready':True})
if __name__=='__main__':unittest.main(verbosity=2)
