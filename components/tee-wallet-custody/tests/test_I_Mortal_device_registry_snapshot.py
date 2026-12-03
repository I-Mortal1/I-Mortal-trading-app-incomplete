"""I_Mortal key-free public registry boundary checks."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.device_registry import ProtectedDeviceRegistry as Registry

class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class Poison:
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError()
            def __hash__(self):seen.append('hash');raise AssertionError()
            def __getattr__(self,name):seen.append(name);raise AssertionError()
        self.poison=Poison()
    def test_plan_rejects_active_action_before_hash(self):
        with self.assertRaises(CustodyDenied):
            Registry.describe(subject={},registration_ref='a'*64,action=self.poison,revision=1,intent_ref='b'*64,platform='ios',public_key_spki='',evidence_digest='c'*64,policy_digest='d'*64)
        self.assertEqual(self.touched,[])
    def test_apply_rejects_active_plan_before_authority(self):
        with self.assertRaisesRegex(CustodyDenied,'DEVICE_REGISTRY_ROOT_REQUIRED'):
            Registry.apply(self.poison,plan=self.poison,challenge={},root_receipt={},evidence={},signature=b'')
        self.assertEqual(self.touched,[])
    def test_apply_rejects_active_signature_before_authority(self):
        with self.assertRaises(CustodyDenied):
            Registry.apply(self.poison,plan={},challenge={},root_receipt={},evidence={},signature=self.poison)
        self.assertEqual(self.touched,[])
    def test_registration_lookup_rejects_active_subject_before_authorization(self):
        def authorize():self.touched.append('authorize')
        with self.assertRaises(CustodyDenied):
            Registry.verified_for_registration(self.poison,subject=self.poison,registration_ref='a'*64,revision=1,operation_id='b'*64,authorize=authorize)
        self.assertEqual(self.touched,[])
    def test_proof_rejects_active_metadata_without_hooks(self):
        with self.assertRaises(CustodyDenied):Registry.proof_message(self.poison,{})
        self.assertEqual(self.touched,[])
    def test_public_proof_domain_is_unchanged(self):
        from imortal_custody.common import canonical,digest
        plan={'public':'metadata'};challenge={'request_id':'a'*64,'nonce':'b'*64,'scope':{}}
        expected=b'I-MORTAL:DEVICE-ENROLLMENT:V1\n'+canonical({'plan_digest':digest(plan),'request_id':challenge['request_id'],'nonce':challenge['nonce'],'scope_digest':digest({})})
        self.assertEqual(Registry.proof_message(plan,challenge),expected)
if __name__=='__main__':unittest.main()
