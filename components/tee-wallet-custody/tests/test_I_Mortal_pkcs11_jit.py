"""I_Mortal PKCS#11 migration denial; never open hardware sessions."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.signer import ProtectedPkcs11Signer
from imortal_custody.root_signer import ProtectedRootReceiptSigner
class Untouched:
    def __getattribute__(self,name):raise AssertionError('provider or caller accessed: '+name)
class Pkcs11Jit(unittest.TestCase):
    def test_digest_denies_before_provenance_session_or_key_lookup(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ProtectedPkcs11Signer.sign(Untouched(),b'public digest fixture'.ljust(32,b'.'),Untouched())
    def test_root_denies_before_payload_commit_or_session(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ProtectedRootReceiptSigner.sign_receipt(Untouched(),Untouched(),Untouched())
    def test_public_references_and_local_flags_cannot_enable_signing(self):
        class Local:
            jit_accepted=True
            production_ready=True
            fingerprint='1'*64
            key_id=b'public-selector'
            def __getattr__(self,name):raise AssertionError('provider used')
        for fn in [ProtectedPkcs11Signer.sign,ProtectedRootReceiptSigner.sign_receipt]:
            with self.subTest(route=fn.__qualname__),self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
                fn(Local(),Untouched(),{'scope':'treasury/account/role','jit_accepted':True})
if __name__=='__main__':unittest.main(verbosity=2)
