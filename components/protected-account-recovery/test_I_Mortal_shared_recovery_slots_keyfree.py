"""I_Mortal public slot compatibility and issuer-import separation."""
import ast,json,sys,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'tee-wallet-custody')]
from I_Mortal_shared_recovery_slots import shared_recovery_issue_slot
from imortal_custody.common import CustodyDenied
vectors=json.loads((HERE/'I_Mortal-shared-slot-public-vectors.json').read_text(encoding='utf-8-sig'))['vectors']
class Tests(unittest.TestCase):
 def test_grant_golden_vectors(self):
  for row in vectors:
   if row['kind']=='grant':self.assertEqual(shared_recovery_issue_slot(row['kind'],row['ref']),row['expected'])
 def test_factor_golden_vectors(self):
  for row in vectors:
   if row['kind']=='factor':self.assertEqual(shared_recovery_issue_slot(row['kind'],row['ref']),row['expected'])
 def test_domains_remain_separate(self):self.assertNotEqual(shared_recovery_issue_slot('grant','1'*64),shared_recovery_issue_slot('factor','1'*64))
 def test_unknown_kind_denied(self):
  for value in ('issuer','Grant','',None,[],True):
   with self.assertRaises(CustodyDenied):shared_recovery_issue_slot(value,'1'*64)
 def test_active_kind_has_no_hash_or_equality_hooks(self):
  calls=[]
  class Active(str):
   def __hash__(self):calls.append('hash');raise AssertionError()
   def __eq__(self,other):calls.append('equal');raise AssertionError()
  with self.assertRaises(CustodyDenied):shared_recovery_issue_slot(Active('grant'),'1'*64)
  self.assertEqual(calls,[])
 def test_active_reference_denied_without_conversion(self):
  calls=[]
  class Active(str):
   def __str__(self):calls.append('string');raise AssertionError()
  with self.assertRaises(CustodyDenied):shared_recovery_issue_slot('grant',Active('1'*64))
  self.assertEqual(calls,[])
 def test_malformed_references_denied(self):
  for value in ('1'*63,'1'*65,'G'*64,None,b'1'*64,True):
   with self.assertRaises(CustodyDenied):shared_recovery_issue_slot('grant',value)
 def test_commit_verifier_uses_public_helper_only(self):
  tree=ast.parse((HERE/'shared_recovery_commit.py').read_text())
  imports=[n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)]
  self.assertIn('I_Mortal_shared_recovery_slots',imports)
  self.assertNotIn('shared_recovery_issuer',imports)
  calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='shared_recovery_issue_slot']
  self.assertEqual(len(calls),2)
 def test_issuer_compatibility_method_forwards(self):
  tree=ast.parse((HERE/'shared_recovery_issuer.py').read_text())
  cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='ProtectedSharedRecoveryGrantIssuer')
  method=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='slot')
  self.assertEqual(len(method.body),1);self.assertIsInstance(method.body[0],ast.Return)
  self.assertEqual(method.body[0].value.func.id,'shared_recovery_issue_slot')
 def test_helper_never_imports_signing_services(self):
  forbidden=('shared_recovery_issuer','shared_recovery_hsm','imortal_custody.registration_tee','imortal_custody.treasury_jit','imortal_custody.private_records')
  self.assertFalse(any(name in sys.modules for name in forbidden))
