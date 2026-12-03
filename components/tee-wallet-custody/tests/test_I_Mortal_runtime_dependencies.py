"""I_Mortal public loaded-module metadata tests, no loading/builds/keys."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from types import ModuleType
from importlib.machinery import ModuleSpec,SourceFileLoader,ExtensionFileLoader,EXTENSION_SUFFIXES
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
import imortal_custody.runtime_dependencies as deps

class I_MortalRuntimeDependencies(unittest.TestCase):
 def registry(self,modules):return patch.object(deps,'_module_snapshot',return_value=tuple(modules.items()))
 def module(self,name='imortal_custody.public_fixture',native=False):
  path=str(Path(__file__).parent/('I_Mortal-metadata'+(EXTENSION_SUFFIXES[0] if native else '.py')));module=ModuleType(name);module.__file__=path
  loader=(ExtensionFileLoader if native else SourceFileLoader)(name,path);module.__spec__=ModuleSpec(name,loader,origin=path);return module
 def test_source_and_native_metadata_are_detached_artifact_paths(self):
  first=self.module();second=self.module('imortal_custody.native_fixture',True)
  with self.registry({first.__name__:first,second.__name__:second,'third_party':object()}):result=deps.loaded_runtime_artifacts()
  self.assertEqual(set(result),{Path(first.__file__),Path(second.__file__)});first.__file__='changed';self.assertNotIn(Path('changed'),result)
 def test_unknown_loader_origin_or_path_mismatch_denies(self):
  for field,value in [('origin','different'),('loader',object())]:
   module=self.module();setattr(module.__spec__,field,value)
   with self.registry({module.__name__:module}),self.assertRaises(CustodyDenied):deps.loaded_runtime_artifacts()
  module=self.module();module.__spec__.loader.path='different'
  with self.registry({module.__name__:module}),self.assertRaises(CustodyDenied):deps.loaded_runtime_artifacts()
 def test_module_subclass_metadata_hooks_are_not_read(self):
  reads=[]
  class Active(ModuleType):
   def __getattribute__(self,name):reads.append(name);raise AssertionError('unread')
  with self.registry({'imortal_custody.active':Active('imortal_custody.active')}),self.assertRaises(CustodyDenied):deps.loaded_runtime_artifacts()
  self.assertEqual(reads,[])
 def test_missing_or_relative_module_artifact_denies(self):
  for path in (None,'relative.py'):
   module=self.module();module.__file__=path
   with self.registry({module.__name__:module}),self.assertRaises(CustodyDenied):deps.loaded_runtime_artifacts()
 def test_active_metadata_values_are_rejected_without_comparison_hooks(self):
  reads=[]
  class Active:
   def __eq__(self,other):reads.append('eq');return True
   def __ne__(self,other):reads.append('ne');return False
  for owner,key in [('module','__name__'),('spec','name'),('spec','origin'),('loader','name'),('loader','path')]:
   module=self.module();target=module if owner=='module' else module.__spec__ if owner=='spec' else module.__spec__.loader;vars(target)[key]=Active()
   with self.registry({'imortal_custody.public_fixture':module}),self.assertRaises(CustodyDenied):deps.loaded_runtime_artifacts()
  self.assertEqual(reads,[])

if __name__=='__main__':unittest.main(verbosity=2)
