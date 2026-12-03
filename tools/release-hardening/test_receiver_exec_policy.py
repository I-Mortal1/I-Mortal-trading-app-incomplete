"""Portable native argv/profile drift check; not native execution acceptance."""
import importlib.util,json,re,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
s=importlib.util.spec_from_file_location('policy',Path(__file__).with_name('receiver_node_policy.py'));policy=importlib.util.module_from_spec(s);s.loader.exec_module(policy)
class Tests(unittest.TestCase):
 def options(self):
  source=(ROOT/'components/tee-secret-runtime/receiver_exec.c').read_text();block=source.split('char *const args[]={',1)[1].split('NULL};',1)[0]
  return [json.loads(v) for v in re.findall(r'"(?:[^"\\]|\\.)*"',block)]
 def test_native_argv_matches_reviewed_fixed_options(self):
  self.assertEqual(self.options(),['imortal-model-receiver',*policy.OPTIONS,'--allow-fs-read=/proc/self/fd/4','--preserve-symlinks-main','--experimental-default-type=module','/proc/self/fd/4'])
 def test_only_exact_bootstrap_descriptor_read_is_added(self):
  actual=self.options();self.assertEqual([v for v in actual if v.startswith('--allow-fs-read=') and v not in policy.OPTIONS],['--allow-fs-read=/proc/self/fd/4'])
if __name__=='__main__':unittest.main()
