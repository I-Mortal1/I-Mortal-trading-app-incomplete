"""Release tooling tests, separate from compiled service acceptance."""
import ast
import dataclasses
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from release_hardening import harden_source,HardeningDenied,PRIVATE_NAMES

class HardeningTests(unittest.TestCase):
    def test_capsule_receiver_private_helper_and_public_api(self):
        source='class A:\n def _capsule(self,x): return x\n def serve_capsule(self,x): return self._capsule(x)\n'
        ns={};exec(harden_source(source,'provider_authority'),ns)
        self.assertEqual(ns['A']().serve_capsule(b'public'),b'public');self.assertFalse(hasattr(ns['A'],'_capsule'))
    def test_public_capsule_decoder_entry_point_preserved(self):
        source='def _binding(x): return x\ndef decode_admission_capsule(x): return _binding(x)\n'
        ns={};exec(harden_source(source,'provider_authority'),ns)
        self.assertEqual(ns['decode_admission_capsule'](b'public'),b'public');self.assertNotIn('_binding',ns)
    def test_inherited_deadline_api_preserved_with_private_helper_renaming(self):
        text='def _deadline(x): return x\nclass A:\n def _serve(self,x): return _deadline(x)\n def serve_before(self,x): return self._serve(x)\n'
        ns={};exec(harden_source(text,'provider_authority'),ns)
        self.assertEqual(ns['A']().serve_before(7),7)
        self.assertNotIn('_deadline',ns);self.assertFalse(hasattr(ns['A'],'_serve'))
    def test_deterministic(self):
        source='def _binding(x):\n return x+1\n'
        self.assertEqual(harden_source(source,'provider_authority'),harden_source(source,'provider_authority'))
    def test_runtime_helpers_renamed(self):
        namespace={};exec(harden_source('class A:\n def _key(self,x): return x+1\n def handle(self,x): return self._key(x)\n','provider_authority'),namespace)
        self.assertEqual(namespace['A']().handle(4),5);self.assertFalse(hasattr(namespace['A'],'_key'));self.assertTrue(hasattr(namespace['A'],PRIVATE_NAMES['_key']))
    def test_public_dataclass_abi_and_frozen_semantics(self):
        namespace={'__name__':__name__};source='from dataclasses import dataclass\n@dataclass(frozen=True)\nclass Request:\n role:int\n version:int\n'
        exec(harden_source(source,'provider_authority'),namespace);request=namespace['Request'](role=1,version=7)
        self.assertEqual((request.role,request.version),(1,7));self.assertIsNone(namespace['Request'].__doc__)
        with self.assertRaises(dataclasses.FrozenInstanceError):request.role=2
    def test_docstrings_removed(self):
        tree=ast.parse(harden_source('"module policy"\nclass A:\n "class policy"\n def handle(self):\n  "method policy"\n  return 1\n','provider_authority'))
        self.assertIsNone(ast.get_docstring(tree));self.assertIsNone(ast.get_docstring(tree.body[0]));self.assertIsNone(ast.get_docstring(tree.body[0].body[0]))
    def test_cross_module_import_preserved(self):
        module=types.ModuleType('provider_authority');exec(harden_source('def _binding(x): return x+1\n','provider_authority'),module.__dict__)
        with patch.dict(sys.modules,{'provider_authority':module}):
            namespace={};exec(harden_source('from provider_authority import _binding\ndef consume(x): return _binding(x)\n','provider_pairs'),namespace);self.assertEqual(namespace['consume'](3),4)
    def test_wire_literals_unchanged(self):
        source="DOMAIN=b'I-MORTAL:PROVIDER-ADMISSION:V1\\0'\nERROR='PROVIDER_PAIR_DENIED_OR_UNCERTAIN_DO_NOT_RETRY'\n"
        namespace={};exec(harden_source(source,'provider_pairs'),namespace);self.assertEqual(namespace['DOMAIN'],b'I-MORTAL:PROVIDER-ADMISSION:V1\0');self.assertEqual(namespace['ERROR'],'PROVIDER_PAIR_DENIED_OR_UNCERTAIN_DO_NOT_RETRY')
    def test_external_journal_methods_unchanged(self):
        text=harden_source('def consume(journal): return journal._append(journal._current)\n','provider_pairs');self.assertIn('journal._append',text);self.assertIn('journal._current',text)
    def test_unreviewed_module_denied(self):
        with self.assertRaises(HardeningDenied):harden_source('x=1','trading_model')
    def test_opaque_collision_denied(self):
        with self.assertRaises(HardeningDenied):harden_source('_r01=1','provider_authority')
    def test_unknown_private_helper_denied(self):
        with self.assertRaises(HardeningDenied):harden_source('def _new_policy(): pass','provider_authority')
    def test_dynamic_helper_reference_denied(self):
        with self.assertRaises(HardeningDenied):harden_source("def handle(x): return getattr(x,'_state')",'provider_pairs')
    def test_external_attribute_denied(self):
        with self.assertRaises(HardeningDenied):harden_source('def handle(x): return x._state()','provider_pairs')
    def test_external_import_denied(self):
        with self.assertRaises(HardeningDenied):harden_source('from external import _binding','provider_pairs')
    def test_wildcard_denied(self):
        with self.assertRaises(HardeningDenied):harden_source('from provider_authority import *','provider_pairs')

if __name__=='__main__':unittest.main()
