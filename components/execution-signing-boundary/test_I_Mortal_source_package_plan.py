"""I_Mortal source-plan policy tests; no compiler, signer or application imports."""
import json
from pathlib import Path
import unittest
import source_package_plan as plan

class Tests(unittest.TestCase):
    def sample(self):return json.loads((Path(__file__).parent/'I_Mortal-source-package-plan.json').read_bytes())
    def test_exact_disabled_plan(self):plan.validate(self.sample())
    def test_aliased_dynamic_loaders_rejected(self):
        for source in ('import importlib as loader','from importlib import import_module as load','import importlib.util','import runpy as runner','from builtins import eval as evaluate'):
            with self.subTest(source=source),self.assertRaises(ValueError):plan.source_imports(source,'signed_claims')
    def test_dynamic_builtin_references_and_wildcard_imports_rejected(self):
        for source in ('load = __import__','evaluate = eval','execute = exec','build = compile','obj.__import__(name)','obj.eval(value)','obj.exec(value)','from imortal_custody.common import *'):
            with self.subTest(source=source),self.assertRaises(ValueError):plan.source_imports(source,'signed_claims')
    def test_static_aliases_and_public_parser_remain_supported(self):
        self.assertEqual(plan.source_imports('import hashlib as digest\nfrom .common import canonical as encode\nimport re\npattern = re.compile("public")','imortal_custody.signer'),{'hashlib','imortal_custody.common','re'})
    def test_activation_flags_rejected(self):
        for field in plan.FALSE_FLAGS:
            value=self.sample();value[field]=True
            with self.subTest(field=field),self.assertRaises(ValueError):plan.validate(value)
    def test_missing_module_or_dependency_rejected(self):
        for field in ('modules','custody_modules','native_sources','platforms'):
            value=self.sample();value[field].pop()
            with self.assertRaises(ValueError):plan.validate(value)
    def test_extra_fields_or_path_substitution_rejected(self):
        value=self.sample();value['credential']='untrusted'
        with self.assertRaises(ValueError):plan.validate(value)
        value=self.sample();value['native_sources'][0]='../outside.c'
        with self.assertRaises(ValueError):plan.validate(value)
    def test_exact_platform_and_role_source_order(self):
        value=self.sample();value['platforms'].reverse()
        with self.assertRaises(ValueError):plan.validate(value)
        value=self.sample();value['modules'].append(value['modules'][0])
        with self.assertRaises(ValueError):plan.validate(value)
    def test_source_audit_preserves_build_denial(self):
        result=plan.audit()
        self.assertEqual(len(result['first_party_modules']),16)
        self.assertTrue(result['builder_security_denial_preserved'])
        self.assertFalse(result['application_modules_imported'])
        self.assertFalse(result['build_run'])
        self.assertFalse(result['external_dependency_closure_accepted'])
    def test_scope_client_excludes_legacy_signing_imports(self):
        graph=plan.audit()['first_party_modules'];pending=['jit_scope_resolver'];seen=set()
        while pending:
            name=pending.pop()
            if name in seen:continue
            seen.add(name);pending.extend(graph[name])
        self.assertEqual(seen,{'jit_scope_resolver','public_verification','imortal_custody','imortal_custody.common','imortal_custody.treasury_jit_intent','imortal_custody.treasury_jit_native_wire'})
    def test_registry_excludes_hsm_adapter_imports(self):
        graph=plan.audit()['first_party_modules'];pending=['signed_registry'];seen=set()
        while pending:
            name=pending.pop()
            if name in seen:continue
            seen.add(name);pending.extend(graph[name])
        self.assertEqual(seen,{'signed_registry','public_verification','imortal_custody','imortal_custody.common','imortal_custody.kms_resource'})
    def test_claim_excludes_signer_adapter_imports(self):
        graph=plan.audit()['first_party_modules'];pending=['signed_claims'];seen=set()
        while pending:
            name=pending.pop()
            if name in seen:continue
            seen.add(name);pending.extend(graph[name])
        self.assertEqual(seen,{'signed_claims','execution_scope_schema','public_verification','imortal_custody','imortal_custody.common','imortal_custody.kms_resource','imortal_custody.treasury_jit'})

if __name__=='__main__':unittest.main(verbosity=2)
