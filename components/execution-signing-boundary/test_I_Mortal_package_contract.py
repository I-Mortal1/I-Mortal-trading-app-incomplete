"""I_Mortal metadata/source registration only; never imports the blocked builder."""
import ast
from pathlib import Path
import unittest
import package_contract as contract
from source_package_plan import MODULES,CUSTODY

BASE=Path(__file__).parent
SUFFIX='.cpython-314-x86_64-linux-gnu.so'
class Tests(unittest.TestCase):
    def names(self):return [n+SUFFIX for n in MODULES]
    def artifacts(self):return {'imortal_custody/__init__.py':'1'*64,**{n.replace('.','/')+SUFFIX:'2'*64 for n in CUSTODY if n!='imortal_custody'}}
    def test_exact_declared_modules(self):contract.validate_execution_module_names(self.names(),extension_suffix=SUFFIX)
    def test_omitted_resolver_or_extra_source_denies(self):
        for names in (self.names()[:-1],self.names()+['extra.py']):
            with self.assertRaises(ValueError):contract.validate_execution_module_names(names,extension_suffix=SUFFIX)
    def test_duplicate_path_and_wrong_platform_suffix_deny(self):
        for name in ('../guarded_hsm.so','guarded_hsm.pyd','guarded_hsm\n.so','signed_claims.other.so'):
            names=self.names();names[0]=name
            with self.assertRaises(ValueError):contract.validate_execution_module_names(names,extension_suffix=SUFFIX)
    def test_exact_custody_modules_present(self):contract.validate_custody_artifacts(self.artifacts(),extension_suffix=SUFFIX)
    def test_missing_new_custody_module_denies(self):
        value=self.artifacts();value.pop('imortal_custody/treasury_jit_native_wire'+SUFFIX)
        with self.assertRaises(ValueError):contract.validate_custody_artifacts(value,extension_suffix=SUFFIX)
    def test_unsafe_or_ambiguous_core_artifacts_deny(self):
        for key in ('../other.so','C:/outside.so','imortal_custody/common.other.so'):
            value=self.artifacts();value[key]='3'*64
            with self.assertRaises(ValueError):contract.validate_custody_artifacts(value,extension_suffix=SUFFIX)
    def test_generated_setup_uses_exact_module_tuple(self):
        tree=ast.parse(contract.setup_source())
        tuples=[ast.literal_eval(n) for n in ast.walk(tree) if isinstance(n,ast.Tuple) and all(isinstance(v,ast.Constant) for v in n.elts)]
        self.assertIn(MODULES,tuples)
    def test_compiled_test_selection_is_keyfree_and_counted(self):
        self.assertEqual(contract.COMPILED_TEST_MODULES,('test_I_Mortal_guarded_hsm_jit_keyfree','test_I_Mortal_claim_jit_keyfree','test_registry_ipc'))
        count=0
        for name in contract.COMPILED_TEST_MODULES:
            tree=ast.parse((BASE/(name+'.py')).read_bytes())
            count+=sum(isinstance(n,ast.FunctionDef) and n.name.startswith('test_') for n in ast.walk(tree))
        self.assertEqual(count,contract.COMPILED_TEST_COUNT)
        tree=ast.parse((BASE/'test_release_hardening.py').read_bytes())
        self.assertEqual(sum(isinstance(n,ast.FunctionDef) and n.name.startswith('test_') for n in ast.walk(tree)),contract.HARDENING_TEST_COUNT)
    def test_builder_retains_denial_and_contract_calls(self):
        tree=ast.parse((BASE/'build_candidate.py').read_bytes())
        self.assertIsInstance(tree.body[1],ast.Raise)
        self.assertEqual(tree.body[1].exc.args[0].value,'I_Mortal_PREBUILD_SECURITY_DENIED')
        calls={n.func.id for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)}
        self.assertTrue({'audit_source_plan','validate_execution_module_names','validate_custody_artifacts','setup_source'}<=calls)
        loops=[n for n in ast.walk(tree) if isinstance(n,ast.For) and isinstance(n.iter,ast.Name) and n.iter.id=='MODULES']
        self.assertGreaterEqual(len(loops),2)
    def test_wrong_sdk_suffix_rejected(self):
        other='.cpython-312-x86_64-linux-gnu.so'
        with self.assertRaises(ValueError):contract.validate_execution_module_names(self.names(),extension_suffix=other)
        with self.assertRaises(ValueError):contract.validate_custody_artifacts(self.artifacts(),extension_suffix=other)
        for suffix in (None,'.so','.pyd','../outside.so'):
            with self.assertRaises(ValueError):contract.validate_execution_module_names(self.names(),extension_suffix=suffix)
    def test_source_bytecode_and_package_shadow_rejected(self):
        for name in ('imortal_custody/common.py','imortal_custody/common.pyc','imortal_custody/__pycache__/common.cpython-314.pyc','imortal_custody/common/__init__.py','imortal_custody/common/data.json'):
            value=self.artifacts();value[name]='3'*64
            with self.subTest(name=name),self.assertRaises(ValueError):contract.validate_custody_artifacts(value,extension_suffix=SUFFIX)
    def test_builder_selects_sdk_suffix_for_each_contract_check(self):
        tree=ast.parse((BASE/'build_candidate.py').read_bytes())
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in ('validate_execution_module_names','validate_custody_artifacts')]
        self.assertEqual(len(calls),3)
        for call in calls:
            argument=next(k.value for k in call.keywords if k.arg=='extension_suffix')
            self.assertEqual(ast.dump(argument),ast.dump(ast.parse("sysconfig.get_config_var('EXT_SUFFIX')",mode='eval').body))

if __name__=='__main__':unittest.main(verbosity=2)
