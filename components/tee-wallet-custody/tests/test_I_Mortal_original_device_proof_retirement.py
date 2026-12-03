"""I_Mortal key-free legacy proof denial; no enrolled device/native acceptance."""
import ast,unittest
from pathlib import Path
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.device_wallet_binding import ProtectedDeviceWalletBindings as Wallet
from imortal_custody.account_devices import ProtectedAccountDevices as Devices

class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class Poison:
            def __getattribute__(self,name):seen.append(name);raise AssertionError('provider touched')
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError('copy touched')
            def __hash__(self):seen.append('hash');return 1
        self.poison=Poison()
        self.subject={k:v*64 for k,v in zip(('account_ref','device_ref','session_ref','grant_ref'),'abcd')}
    def test_owner_signature_denies_before_any_provider(self):
        with self.assertRaisesRegex(CustodyDenied,'^ORIGINAL_DEVICE_KEY_PROOF_RETIRED$'):
            Wallet.apply(self.poison,plan=self.poison,challenge=self.poison,root_receipt=self.poison,evidence=self.poison,owner_signature=b'fixture-not-a-signature')
        self.assertEqual(self.touched,[])
    def test_reserve_without_owner_signature_still_denies_before_authority(self):
        with self.assertRaises(CustodyDenied):Wallet.apply(self.poison,plan={'action':'reserve'},challenge={},root_receipt={},evidence={})
        self.assertEqual(self.touched,[])
    def test_wallet_proof_messages_are_not_constructed(self):
        for role in ('owner','approval'):
            with self.assertRaisesRegex(CustodyDenied,'^ROLE_SEPARATED_WALLET_PROOF_REQUIRED$'):Wallet.proof_message(self.poison,self.poison,role)
        self.assertEqual(self.touched,[])
    def test_legacy_login_and_proof_verifier_deny_before_arguments_or_providers(self):
        with self.assertRaisesRegex(CustodyDenied,'^ROLE_SEPARATED_DEVICE_AUTH_REQUIRED$'):
            Devices.prove_login(self.poison,plan=self.poison,challenge=self.poison,root_receipt=self.poison,signature=self.poison)
        with self.assertRaises(CustodyDenied):Devices._proof(self.poison,self.poison,self.poison)
        with self.assertRaises(CustodyDenied):Devices.proof_message(self.poison,self.poison,'actor')
        self.assertEqual(self.touched,[])
    def test_device_mutation_keeps_jit_denial_and_no_provider_access(self):
        with self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            Devices.apply(self.poison,plan=self.poison,challenge=self.poison,root_receipt=self.poison)
        self.assertEqual(self.touched,[])
    def test_device_mutation_has_permanent_role_migration_barrier_after_jit(self):
        path=Path(__file__).resolve().parents[1]/'imortal_custody/account_devices.py'
        tree=ast.parse(path.read_text());cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='ProtectedAccountDevices')
        method=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='apply')
        self.assertIsInstance(method.body[0],ast.Expr);self.assertIsInstance(method.body[1],ast.Raise)
    def test_plain_device_metadata_still_builds_without_signing(self):
        plan=Devices.describe(subject=self.subject,registration_ref='e'*64,action='link',revision=2,target_device_ref='f'*64,intent_ref='1'*64,evidence_ref='2'*64,policy_digest='3'*64)
        self.assertEqual(plan['subject_digest'],digest(self.subject));self.assertEqual(plan['action'],'link')
        login=Devices.describe_login(subject=self.subject,registration_ref='e'*64,revision=2,intent_ref='1'*64)
        self.assertEqual(login['subject_digest'],digest(self.subject))
    def test_active_metadata_is_rejected_without_hooks(self):
        with self.assertRaises(CustodyDenied):Devices.describe(subject=self.subject,registration_ref='e'*64,action=self.poison,revision=2,target_device_ref='f'*64,intent_ref='1'*64,evidence_ref='2'*64,policy_digest='3'*64)
        self.assertEqual(self.touched,[])
if __name__=='__main__':unittest.main(verbosity=2)
