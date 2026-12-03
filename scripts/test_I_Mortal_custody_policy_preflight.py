"""I_Mortal pure public custody policy checks; no hardware, signing or cloud."""
import copy,json,unittest
from pathlib import Path
import test_prepare_authority_rollout as integration
m=integration.module
ROOT=Path(__file__).resolve().parents[1]
class Tests(unittest.TestCase):
    def setUp(self):
        self.plans={p:json.loads((ROOT/p).read_bytes()) for p in m.CUSTODY_PLANS}
        self.policy=json.loads((ROOT/m.JIT_POLICY).read_bytes())
    def check(self,policy=None):return m.validate_pending_custody(self.plans,self.policy if policy is None else policy)
    def test_current_declarations_return_no_grant(self):self.assertIsNone(self.check())
    def test_private_or_wrapped_payload_types_cannot_be_declared(self):
        for name in ('private_key','encrypted_private_key','wrapped_key','recovery_share'):
            for append in (False,True):
                p=copy.deepcopy(self.policy)
                if append:p['jit_allowed_identity_values'].append(name)
                else:p['jit_allowed_identity_values'][-1]=name
                with self.subTest(name=name,append=append),self.assertRaises(m.PreflightError):self.check(p)
    def test_every_signing_role_is_required_without_duplicates(self):
        for role in self.policy['separate_roles']:
            p=copy.deepcopy(self.policy);p['separate_roles'].remove(role)
            with self.subTest(role=role),self.assertRaises(m.PreflightError):self.check(p)
        for name in ('manual_wallet','original_registration'):
            p=copy.deepcopy(self.policy);p['separate_roles'][-1]=name
            with self.assertRaises(m.PreflightError):self.check(p)
    def test_executor_prohibitions_cannot_be_dropped(self):
        for capability in self.policy['transaction_executor_denied_capabilities']:
            p=copy.deepcopy(self.policy);p['transaction_executor_denied_capabilities'].remove(capability)
            with self.subTest(capability=capability),self.assertRaises(m.PreflightError):self.check(p)
    def test_expiry_device_custody_recovery_and_tenant_rules_required(self):
        for field in ('jit_authorization_expires_not_public_identifier','device_keys_remain_device_held',
                      'user_funds_remain_per_account','recovery_requires_independent_new_device_key_and_approved_authority_rotation'):
            p=copy.deepcopy(self.policy);p[field]=False
            with self.subTest(field=field),self.assertRaises(m.PreflightError):self.check(p)
    def test_policy_lists_require_plain_exact_string_lists(self):
        for field in ('jit_allowed_identity_values','separate_roles','transaction_executor_denied_capabilities'):
            for value in (None,tuple(self.policy[field]),[True],['unknown']):
                p=copy.deepcopy(self.policy);p[field]=value
                with self.subTest(field=field),self.assertRaises(m.PreflightError):self.check(p)
if __name__=='__main__':unittest.main(verbosity=2)
