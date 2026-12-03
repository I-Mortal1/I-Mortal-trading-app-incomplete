"""I_Mortal public claim denial/scope tests; no positive authority fixture."""
from pathlib import Path
import importlib.util,sys,unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'components/tee-wallet-custody'))
package='imortal_native_mailbox_plan_candidate'
spec=importlib.util.spec_from_file_location(package,Path(__file__).with_name('__init__.py'),submodule_search_locations=[str(Path(__file__).parent)])
p=importlib.util.module_from_spec(spec);sys.modules[package]=p;spec.loader.exec_module(p)
spec=importlib.util.spec_from_file_location(package+'.plans',Path(__file__).with_name('plans.py'))
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)

class Poison:
    calls=0
    def __getattr__(self,name):Poison.calls+=1;raise AssertionError()
    def __deepcopy__(self,memo):Poison.calls+=1;raise AssertionError()

class Tests(unittest.TestCase):
    def setUp(self):
        self.event=dict(plan={'public':'plan'},challenge={'scope':{'subject':{'public':'operator'}}})
        self.scope=dict(plan_digest=m.digest(self.event['plan']),root_request_digest=m.digest(self.event['challenge']),
            operator_digest=m.digest(self.event['challenge']['scope']['subject']),purpose='verification-mailbox',action='enroll')
    def test_public_scope_exact(self):self.assertTrue(m._scope_matches(self.event,self.scope))
    def test_every_scope_binding_must_match(self):
        for field in self.scope:
            with self.subTest(field=field):self.assertFalse(m._scope_matches(self.event,{**self.scope,field:'wrong'}))
    def test_uniswap_domain_rejected(self):
        self.assertFalse(m._scope_matches(self.event,{**self.scope,'purpose':'uniswap-enrollment'}))
    def test_inherited_ssl_connection_path_disabled(self):
        obj=object.__new__(m.ProtectedNativeMailboxOperatorPlans)
        with self.assertRaises(m.CustodyDenied):obj._connection(Poison())
    def test_foreign_channel_denied_before_hooks_or_journal(self):
        obj=object.__new__(m.ProtectedNativeMailboxOperatorPlans);Poison.calls=0
        # Explicit denial seam: no valid store, authority or native channel.
        with patch.object(m.ProtectedNativeMailboxOperatorPlans,'_profile',return_value=None):
            with self.assertRaises(m.CustodyDenied):obj.claim(connection=Poison(),binding=Poison(),authority=Poison(),admission=Poison(),native_admission=Poison())
        self.assertEqual(Poison.calls,0)
    def test_missing_native_admission_never_uses_legacy_claim(self):
        obj=object.__new__(m.ProtectedNativeMailboxOperatorPlans)
        with patch.object(m.ProtectedNativeMailboxOperatorPlans,'_profile',return_value=None),patch.object(m.ProtectedMailboxOperatorPlans,'claim') as legacy:
            with self.assertRaises(m.CustodyDenied):obj.claim(connection=None,binding={},authority=None,admission=None)
        legacy.assert_not_called()

if __name__=='__main__':unittest.main()
