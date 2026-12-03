"""I_Mortal loaded first-party module artifacts; not executable-memory proof."""
import sys
from types import ModuleType
from importlib.machinery import ModuleSpec,SourceFileLoader,SourcelessFileLoader,ExtensionFileLoader
from pathlib import Path
from .common import CustodyDenied
def _module_snapshot():
 if type(sys.modules) is not dict:raise ValueError()
 return tuple(sys.modules.items())

def loaded_runtime_artifacts():
 try:
  paths=set()
  for name,module in _module_snapshot():
   if type(name) is not str or not (name=='imortal_custody' or name.startswith('imortal_custody.')):continue
   if type(module) is not ModuleType:raise ValueError()
   fields=vars(module);path=fields.get('__file__');spec=fields.get('__spec__');module_name=fields.get('__name__')
   if type(path) is not str or not path or any(ord(c)<32 for c in path) or not Path(path).is_absolute() or type(module_name) is not str or module_name!=name or type(spec) is not ModuleSpec:raise ValueError()
   metadata=vars(spec);loader=metadata.get('loader');spec_name=metadata.get('name');origin=metadata.get('origin')
   if (type(spec_name) is not str or type(origin) is not str or spec_name!=name or origin!=path
       or type(loader) not in (SourceFileLoader,SourcelessFileLoader,ExtensionFileLoader)):raise ValueError()
   location=vars(loader);loader_name=location.get('name');loader_path=location.get('path')
   if type(loader_name) is not str or type(loader_path) is not str or loader_name!=name or loader_path!=path:raise ValueError()
   paths.add(Path(path))
  if not paths:raise ValueError()
  return tuple(sorted(paths,key=str))
 except Exception:raise CustodyDenied('SIGNED_IMMUTABLE_SNP_RUNTIME_REQUIRED') from None
