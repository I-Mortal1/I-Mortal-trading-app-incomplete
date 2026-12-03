"""I_Mortal direct account mutation denial; public fixtures, no keys/providers."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.account_devices import ProtectedAccountDevices
from imortal_custody.common import CustodyDenied

class AccountAuthorityJit(unittest.TestCase):
    def test_all_account_mutations_deny_before_provider_work(self):
        class Provider:
            def __getattribute__(self,name):raise AssertionError('provider accessed: '+name)
        for action in ('initialize','link','revoke','cancel-recovery','request-recovery','complete-recovery'):
            with self.subTest(action=action),self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
                ProtectedAccountDevices.apply(Provider(),plan={'action':action},challenge={},root_receipt={})

    def test_active_request_objects_are_not_inspected(self):
        class Active:
            def __deepcopy__(self,memo):raise AssertionError('caller copied')
            def __getattribute__(self,name):raise AssertionError('caller accessed')
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ProtectedAccountDevices.apply(Active(),plan=Active(),challenge=Active(),root_receipt=Active(),actor_signature=Active(),target_signature=Active(),linked_device_proof=Active())

    def test_local_acceptance_flags_cannot_enable_mutation(self):
        class Local:
            jit_accepted=True
            production_ready=True
            treasury_scope='treasury/account/device'
            def __getattr__(self,name):raise AssertionError('local provider used')
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):
            ProtectedAccountDevices.apply(Local(),plan={'jit_accepted':True,'public_key_fingerprint':'1'*64},challenge={},root_receipt={'production_ready':True})

if __name__=='__main__':unittest.main(verbosity=2)
