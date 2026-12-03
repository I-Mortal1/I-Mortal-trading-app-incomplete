"""I_Mortal prevent request/nonce consumption on unaccepted signing routes."""
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.service import CustodyService
from imortal_custody.session_activation import ProtectedSessionActivation
class Untouched:
    def __getattribute__(self,name):raise AssertionError('caller/provider inspected: '+name)
class CustodySessionJit(unittest.TestCase):
    def test_custody_denies_before_request_journal_attestation_or_leases(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            CustodyService.sign(Untouched(),'public-request',Untouched(),attestation_token=Untouched(),root_receipt={'jit_accepted':True})
    def test_activation_denies_before_plan_root_or_nonce_reservation(self):
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ProtectedSessionActivation.issue(Untouched(),plan=Untouched(),challenge=Untouched(),root_receipt={'production_ready':True})
if __name__=='__main__':unittest.main(verbosity=2)
