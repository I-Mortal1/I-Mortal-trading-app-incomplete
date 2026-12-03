"""Portable public protocol checks only; no client/hardware acceptance."""
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('vectors',Path(__file__).with_name('receiver_message_vectors.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_golden_vectors(self):self.assertEqual(m.vectors(),['b0527430e63c13b94a1fcc4e54f7e5b7e807de43603a16fb8408db3b58d17eed','e23f407383864fcd7f728f600e0f4f90e44b759e3da9a6e929c534f5a2d0d517'])
 def test_each_signed_context_field_changes_digest(self):
  base=list(m.fixture());initial=m.reference(1,*base)
  for index in range(9):
   changed=base.copy()
   if index==0:changed[index]+=1
   elif index==8:changed[index]=(bytes([10])*32,changed[index][1])
   else:changed[index]=bytes([changed[index][0]^1])+changed[index][1:]
   with self.subTest(index=index):self.assertNotEqual(m.reference(1,*changed),initial)
 def test_role_domain_is_distinct(self):self.assertNotEqual(*m.vectors());self.assertEqual(m.DOMAIN[-1],0)
 def test_invalid_public_fields_fail(self):
  base=list(m.fixture())
  for index,value in [(0,True),(0,-1),(0,1<<63),(1,b'0'),(2,bytes(32)),(7,bytes(16)),(8,(bytes([8])*32,bytes([8])*32))]:
   changed=base.copy();changed[index]=value
   with self.subTest(index=index),self.assertRaises(ValueError):m.reference(1,*changed)
 def test_reference_does_not_change_input(self):
  value=m.fixture();snapshot=repr(value);m.reference(1,*value);self.assertEqual(repr(value),snapshot)
if __name__=='__main__':unittest.main()
