"""I_Mortal pure source-pin validation fixtures; no project data reads."""
import ast,re,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
def validator():
    tree=ast.parse((ROOT/'scripts/package-account-access-guest-review.py').read_text(encoding='utf-8'))
    function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='reviewed_source_pins')
    namespace={'re':re}
    exec(compile(ast.Module(body=[function],type_ignores=[]),'<public-pin-validator>','exec'),namespace)
    return namespace['reviewed_source_pins']
class ReviewSourcePins(unittest.TestCase):
    def setUp(self):self.check=validator();self.core={'components/linux-device-host/host.py':'a'*64};self.tests={'scripts/test-compiled-authentication.py':'b'*64}
    def test_established_paths_preserved_and_copied(self):
        core={**self.core,'components/tee-wallet-custody/imortal_custody/__init__.py':'c'*64}
        tests={**self.tests,'components/tee-wallet-custody/tests/test_I_Mortal_case.py':'d'*64,'components/linux-device-host/test_public.py':'e'*64}
        result=self.check(core,tests);self.assertEqual(result,{**core,**tests});result.clear();self.assertTrue(core)
    def test_absolute_traversal_and_secret_paths_denied(self):
        for name in ['../outside.py','C:/private.py','/tmp/private.py','components/tee-wallet-custody/imortal_custody/../private.py','components/tee-wallet-custody/imortal_custody/.env','components/local-trading-agent/protected security/model.py','components\\linux-device-host\\host.py']:
            with self.assertRaises(ValueError):self.check({name:'a'*64},self.tests)
    def test_wrong_root_or_role_denied(self):
        with self.assertRaises(ValueError):self.check(self.tests,self.tests)
        with self.assertRaises(ValueError):self.check(self.core,self.core)
    def test_map_shapes_and_budgets_denied(self):
        for value in [None,[],{}, {'x'+str(n):'a'*64 for n in range(257)}]:
            with self.assertRaises(ValueError):self.check(value,self.tests)
    def test_digest_shape_denied(self):
        for value in [None,1,'A'*64,'a'*63,'a'*65]:
            with self.assertRaises(ValueError):self.check({next(iter(self.core)):value},self.tests)
if __name__=='__main__':unittest.main(verbosity=2)
