"""Cross-platform profile policy only, not client or hardware acceptance."""
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('policy',Path(__file__).with_name('receiver_node_policy.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_exact_profile(self):self.assertEqual(m.validate_options(list(m.OPTIONS)),m.OPTIONS)
 def test_mutated_or_missing_flags(self):
  for i in range(len(m.OPTIONS)):
   values=list(m.OPTIONS);values.pop(i)
   with self.subTest(i=i),self.assertRaises(ValueError):m.validate_options(values)
 def test_dangerous_additions(self):
  for extra in ['--allow-child-process','--allow-worker','--allow-addons','--allow-wasi','--allow-fs-read=/','--allow-fs-write=/','--inspect','--require=evil','--env-file=.env','--no-permission','--tls-keylog=/state/leak']:
   with self.subTest(extra=extra),self.assertRaises(ValueError):m.validate_options(list(m.OPTIONS)+[extra])
 def test_wrong_types(self):
  for value in [None,True,'',m.OPTIONS,{},list(reversed(m.OPTIONS))]:
   with self.subTest(value=type(value)),self.assertRaises(ValueError):m.validate_options(value)
 def test_review_never_authorizes(self):
  v=m.review()
  for key in ['installed','native_factory_accepted','inherited_environment_accepted','fd_inventory_accepted','os_containment_accepted','network_egress_accepted','all_five_platforms_accepted','production_ready','live_signing_enabled']:self.assertIs(v[key],False)
  self.assertIsNone(v['entrypoint'])
if __name__=='__main__':unittest.main()
