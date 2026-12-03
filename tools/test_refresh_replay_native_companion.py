"""I_Mortal fixed native refresh drift policy; public hashes only."""
import importlib.util,unittest
from pathlib import Path
from unittest import mock
spec=importlib.util.spec_from_file_location('I_Mortal_native_refresh',Path(__file__).with_name('refresh-replay-native-companion.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class DriftTests(unittest.TestCase):
 def test_exact_four_changes_only(self):
  old={n:'a'*64 for n in module.DRIFT};new={n:'b'*64 for n in module.DRIFT}
  self.assertEqual(module.validate_drift(old,new),new)
 def test_missing_or_extra_qualified_sources_rejected(self):
  for count in range(4):
   with self.assertRaises(ValueError):module.validate_drift({n:'a'*64 for n in module.DRIFT},{n:'b'*64 for n in module.DRIFT[:count]})
  with self.assertRaises(ValueError):module.validate_drift({n:'a'*64 for n in module.DRIFT},{**{n:'b'*64 for n in module.DRIFT},'components/.env':'c'*64})
 def test_unchanged_claim_cannot_be_requalified(self):
  same={n:'a'*64 for n in module.DRIFT}
  with self.assertRaises(ValueError):module.validate_drift(same,same)
 def test_nonhash_values_rejected(self):
  for value in (True,None,'a'*63,'A'*64,{},1):
   old={n:'a'*64 for n in module.DRIFT};new={n:'b'*64 for n in module.DRIFT};new[module.DRIFT[0]]=value
   with self.subTest(value=value),self.assertRaises(ValueError):module.validate_drift(old,new)
 def test_missing_old_binding_rejected(self):
  with self.assertRaises(ValueError):module.validate_drift({}, {n:'b'*64 for n in module.DRIFT})
 def test_fixture_compiler_environment_has_no_ambient_values(self):
  home=Path(__file__).resolve().parent;cache=home/'public-cache-fixture'
  with mock.patch.dict(module.os.environ,{'IMORTAL_TEST_SENTINEL':'public fixture','GOPROXY':'unreviewed','GOFLAGS':'unreviewed'},clear=True):
   env=module.fixture_environment(cache,home)
  self.assertNotIn('IMORTAL_TEST_SENTINEL',env)
  self.assertEqual(env['GOCACHE'],str(cache));self.assertEqual(env['GOMODCACHE'],str(home/'go/pkg/mod'))
  self.assertEqual(env['GOPROXY'],'off');self.assertEqual(env['GOENV'],'off');self.assertEqual(env['GOWORK'],'off')
  self.assertEqual(env['GOFLAGS'],'');self.assertEqual(env['GOTOOLCHAIN'],'local')
 def test_relative_or_untyped_cache_paths_rejected(self):
  for cache,home in [(Path('relative'),Path(__file__).resolve().parent),('cache',Path(__file__).resolve().parent),(Path(__file__).resolve().parent,Path('relative'))]:
   with self.assertRaises(ValueError):module.fixture_environment(cache,home)
if __name__=='__main__':unittest.main()
