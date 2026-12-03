"""I_Mortal public callable identity tests; no build, key or factory execution."""
from pathlib import Path
import sys
import unittest
import importlib.machinery
from types import ModuleType
from unittest.mock import patch
from contextlib import contextmanager
from functools import wraps, partial
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.snp_runtime import _factory_implementation

def plain_factory():return None
@contextmanager
def context_factory():yield None

class I_MortalFactoryIdentity(unittest.TestCase):
 def test_plain_function_resolves_actual_source(self):self.assertEqual(_factory_implementation(plain_factory),Path(__file__))
 def test_standard_contextmanager_keeps_actual_target_source(self):self.assertEqual(_factory_implementation(context_factory),Path(__file__))
 def test_arbitrary_wrapper_cannot_hide_behind_wrapped_metadata(self):
  calls=[]
  @wraps(plain_factory)
  def wrapper():calls.append('executed')
  with self.assertRaises(ValueError):_factory_implementation(wrapper)
  self.assertEqual(calls,[])
 def test_contextmanager_metadata_must_match_its_closure(self):
  wrapped=contextmanager(plain_factory);wrapped.__wrapped__=context_factory
  with self.assertRaises(ValueError):_factory_implementation(wrapped)
 def test_outer_decorator_cannot_hide_contextmanager_wrapper_code(self):
  @wraps(context_factory)
  def wrapper():return context_factory()
  with self.assertRaises(ValueError):_factory_implementation(wrapper)
 def test_nested_or_cyclic_wrapped_metadata_fails_without_recursion(self):
  @wraps(plain_factory)
  def nested():return None
  with self.assertRaises(ValueError):_factory_implementation(contextmanager(nested))
  def cycle():return None
  cycle.__wrapped__=cycle
  with self.assertRaises(ValueError):_factory_implementation(cycle)

 def python_function_with_native_metadata(self,wrapped):
  name='_I_Mortal_public_native_metadata';module=ModuleType(name);fake=Path(__file__).parent/('I_Mortal-unloaded-fixture'+importlib.machinery.EXTENSION_SUFFIXES[0]);module.__file__=str(fake)
  module.__spec__=importlib.machinery.ModuleSpec(name,importlib.machinery.ExtensionFileLoader(name,str(fake)),origin=str(fake))
  def factory():return None
  factory.__module__=name
  exposed=contextmanager(factory) if wrapped else factory;module.factory=exposed
  # Metadata only: no binary file, extension loading, compilation or factory call.
  with patch.dict(sys.modules,{name:module}):self.assertEqual(_factory_implementation(exposed),Path(__file__))
 def test_python_source_cannot_claim_extension_artifact_by_module_metadata(self):self.python_function_with_native_metadata(False)
 def test_contextmanager_target_cannot_claim_extension_artifact_by_module_metadata(self):self.python_function_with_native_metadata(True)

 def test_python_callable_object_rejects_before_metadata_hooks(self):
  reads=[]
  class Active:
   def __call__(self):raise AssertionError('must not execute')
   def __getattribute__(self,name):
    if name in ('__module__','__name__','__class__','__wrapped__','__file__'):reads.append(name)
    return object.__getattribute__(self,name)
  with self.assertRaises((ValueError,TypeError)):_factory_implementation(Active())
  self.assertEqual(reads,[])
 def test_contextmanager_callable_object_target_rejects_before_metadata_hooks(self):
  reads=[];armed=False
  class Active:
   def __call__(self):raise AssertionError('must not execute')
   def __getattribute__(self,name):
    if armed and name in ('__module__','__name__','__class__','__wrapped__','__file__'):reads.append(name)
    return object.__getattribute__(self,name)
  wrapped=contextmanager(Active());armed=True
  with self.assertRaises((ValueError,TypeError)):_factory_implementation(wrapped)
  self.assertEqual(reads,[])
 def test_partial_class_and_bound_method_factories_are_explicitly_unsupported(self):
  class Owner:
   def factory(self):return None
  for candidate in (partial(plain_factory),Owner,Owner().factory):
   with self.assertRaises(ValueError):_factory_implementation(candidate)

if __name__=='__main__':unittest.main(verbosity=2)
