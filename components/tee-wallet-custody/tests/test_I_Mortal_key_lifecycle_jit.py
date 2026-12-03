"""I_Mortal lifecycle denial; no keys/providers or native compilation."""
from pathlib import Path
import sys,re,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.tee_ed25519 import ProtectedEd25519Engine,TeeEd25519Vault
from imortal_custody.native_ed25519_process import NativeEd25519ProcessProvider
ROOT=Path(__file__).resolve().parents[3]
class Untouched:
    def __getattribute__(self,name):raise AssertionError('caller/provider accessed: '+name)
class LifecycleJit(unittest.TestCase):
    def test_engine_provision_denies_before_nonce_or_provider(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ProtectedEd25519Engine.provision(Untouched(),Untouched(),{'jit_accepted':True},authorize=Untouched())
    def test_vault_provision_denies_before_authority_or_storage(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            TeeEd25519Vault.provision(Untouched(),{'jit_accepted':True})
    def test_native_enroll_denies_before_ipc(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            NativeEd25519ProcessProvider.enroll(Untouched(),Untouched())
    def source(self):return (ROOT/'components/tee-secret-runtime/ed25519_core.c').read_text(encoding='utf-8')
    def test_generate_source_clears_outputs_then_denies(self):
        self.assertRegex(self.source(),r'if \(key_ref\) memset\(key_ref, 0, 32\);\s*if \(public_key\) memset\(public_key, 0, 32\);\s*if \(!key_ref \|\| !public_key\) return -1;\s*if \(imortal_treasury_jit_signing_admission\(\) != 0\) return -1;\s*if \(state != 1')
    def test_seal_source_clears_outputs_then_denies(self):
        self.assertRegex(self.source(),r'if\(sealed\)memset\(sealed,0,IMORTAL_SEALED_MAX\);\s*if\(length\)\*length=0;\s*if\(!sealed \|\| !length\)return -1;\s*if \(imortal_treasury_jit_signing_admission\(\) != 0\) return -1;\s*unsigned char header')
    def test_restore_source_denies_before_ciphertext_access(self):
        self.assertRegex(self.source(),r'int imortal_ed25519_restore\([^\n]+\)\{\s*if \(imortal_treasury_jit_signing_admission\(\) != 0\) return -1;\s*if\(state!=1')
if __name__=='__main__':unittest.main(verbosity=2)
