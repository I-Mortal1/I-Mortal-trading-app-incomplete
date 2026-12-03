"""I_Mortal authority receipt early denial; no state, keys or network."""
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.channel_status_service import GoogleHsmChannelStatusSigner,ChannelReleaseStatusProtocol
from imortal_custody.native_registry_protocol import GoogleHsmNativeReferenceReceiptSigner,NativeReferenceRegistryProtocol
from imortal_custody.inspection_worker import GoogleHsmInspectionReceiptIssuer
from imortal_custody.checkpoint import CheckpointProtocol
class Untouched:
    def __getattribute__(self,name):raise AssertionError('provider or caller accessed: '+name)
class ReceiptJit(unittest.TestCase):
    def test_channel_signer_before_clock_resolver(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            GoogleHsmChannelStatusSigner.sign(Untouched(),Untouched(),request=Untouched(),record=Untouched(),peer_fingerprint=Untouched())
    def test_channel_protocol_before_lock_journal(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ChannelReleaseStatusProtocol.handle(Untouched(),Untouched(),Untouched())
    def test_native_receipt_before_resolver(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            GoogleHsmNativeReferenceReceiptSigner.sign(Untouched(),Untouched())
    def test_native_protocol_before_registry_mutation(self):
        for action in ['snapshot','commit','current','revoke']:
            with self.subTest(action=action),self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
                NativeReferenceRegistryProtocol.handle(Untouched(),{'action':action,'jit_accepted':True},Untouched())
    def test_inspection_issuer_before_payload_resolver(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            GoogleHsmInspectionReceiptIssuer.issue(Untouched(),Untouched())
    def test_checkpoint_protocol_before_storage_cas(self):
        for operation in ['read','cas']:
            with self.subTest(operation=operation),self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
                CheckpointProtocol.handle(Untouched(),{'operation':operation,'jit_accepted':True},Untouched())
if __name__=='__main__':unittest.main(verbosity=2)
