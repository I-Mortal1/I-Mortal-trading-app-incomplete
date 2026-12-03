import ast
from pathlib import Path
import unittest
from release_hardening import harden
class HardeningTests(unittest.TestCase):
 def test_real_module_closed_transform(self):
  result=harden((Path(__file__).parent/'guarded_hsm.py').read_text());tree=ast.parse(result)
  names={n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  self.assertTrue({'ExecutionHsmSigner','sign','__init__','_k01','_k02','_k10'}<=names);self.assertFalse({'_role','_check','_public_execution_record'}&names)
 def test_collision_denied(self):
  with self.assertRaises(ValueError):harden('_k01=1')
 def test_signed_claim_module_closed_transform(self):
  tree=ast.parse(harden((Path(__file__).parent/'signed_claims.py').read_text()))
  names={n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  self.assertTrue({'SignedExecutionClaimClient','__call__','_k05'}<=names);self.assertFalse({'_public','_signature','_budget'}&names)
  imported={alias.name for n in ast.walk(tree) if isinstance(n,ast.ImportFrom) and n.module=='public_verification' for alias in n.names}
  self.assertTrue({'ORDER','_k03','_k04'}<=imported)
 def test_shared_public_verification_closed_transform(self):
  tree=ast.parse(harden((Path(__file__).parent/'public_verification.py').read_text()))
  names={n.name for n in ast.walk(tree) if isinstance(n,ast.FunctionDef)}
  self.assertTrue({'_k03','_k04'}<=names);self.assertFalse({'_public','_signature'}&names)
 def test_public_metadata_transforms_preserve_declarations(self):
  paths=(Path(__file__).parent/'execution_scope_schema.py',Path(__file__).resolve().parents[1]/'tee-wallet-custody/imortal_custody/kms_resource.py')
  for path in paths:
   raw=path.read_text();before=ast.parse(raw);after=ast.parse(harden(raw))
   self.assertEqual([ast.dump(n) for n in before.body if isinstance(n,ast.Assign)],[ast.dump(n) for n in after.body if isinstance(n,ast.Assign)])
 def test_unknown_helper_denied(self):
  with self.assertRaises(ValueError):harden('def _other(): pass')
 def test_scope_resolver_closed_transform(self):
  tree=ast.parse(harden((Path(__file__).parent/'jit_scope_resolver.py').read_text()))
  names={n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  self.assertTrue({'SignedJitScopeResolver','PublicJitScopeEvidence','resolve','_k11'}<=names)
  self.assertNotIn('_scope_budget',names)
 def test_dynamic_helper_denied(self):
  with self.assertRaises(ValueError):harden('name="_role"')
 def test_docs_removed_public_names_preserved(self):
  result=harden('"""module"""\nclass Public:\n """class"""\n def sign(self):\n  """method"""\n  return 1\n');namespace={};exec(result,namespace);self.assertIsNone(namespace['Public'].__doc__);self.assertEqual(namespace['Public']().sign(),1)

class RegistryTransformTests(unittest.TestCase):
 def test_imported_private_helpers_follow_compiled_names(self):
  tree=ast.parse(harden('from signed_claims import _public, _signature\nresult=_public'))
  imports=[n for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)]
  self.assertEqual([a.name for a in imports[0].names],['_k03','_k04'])
  self.assertIn('_k03',{n.id for n in ast.walk(tree) if isinstance(n,ast.Name)})
 def test_registry_transform_preserves_public_ports(self):
  tree=ast.parse(harden((Path(__file__).parent/'signed_registry.py').read_text()))
  names={n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  self.assertTrue({'SignedExecutionKeyRegistry','resolve_execution_key','accounts_for_key','is_system_identity','is_current_execution_key','_k06','_k07'}<=names)
  self.assertFalse({'_fresh','_lookup'}&names)

class IPCTransformTests(unittest.TestCase):
 def test_ipc_transform_preserves_public_boundary(self):
  tree=ast.parse(harden((Path(__file__).parent/'registry_ipc.py').read_text()))
  names={n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  self.assertTrue({'RegistryIPCExchange','__call__','close','_k08','_k09'}<=names)
  self.assertFalse({'_peer','_remaining'}&names)
