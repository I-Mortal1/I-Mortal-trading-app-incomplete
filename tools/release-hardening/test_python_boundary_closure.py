"""I_Mortal dependency-plan checks; no compilation or candidate imports."""
import importlib.util,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('I_Mortal_boundary_closure',Path(__file__).with_name('python_boundary_closure.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='I_Mortal-closure-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        files={name:'import json\n'for name in m.MODULES}
        files['market_dispatch']='import market_request, market_page_registry\n'
        files['supervisor_pipe_binding']='import market_dispatch, supervisor_child_lifecycle\n'
        files['supervisor_market_gate']='import market_admission, supervisor_pipe_binding\n'
        for name,raw in files.items():(self.root/(name+'.py')).write_text(raw)
    def test_exact_seven_module_graph(self):
        result=m.inspect(self.root);self.assertEqual(len(result['modules']),7)
        self.assertFalse(result['candidate_code_imported'])
    def test_missing_helper_denies(self):
        (self.root/'market_request.py').unlink()
        with self.assertRaises(FileNotFoundError):m.inspect(self.root)
    def test_unreviewed_dependency_denies(self):
        (self.root/'market_request.py').write_text('import unreviewed_policy_reader\n')
        with self.assertRaisesRegex(ValueError,'DEPENDENCY_REVIEW_REQUIRED'):m.inspect(self.root)
    def test_dynamic_code_denies(self):
        (self.root/'market_request.py').write_text('value=__import__("json")\n')
        with self.assertRaisesRegex(ValueError,'DYNAMIC_CODE_REVIEW_REQUIRED'):m.inspect(self.root)
    def test_unused_or_disconnected_helper_denies(self):
        (self.root/'market_dispatch.py').write_text('import market_request\n')
        with self.assertRaisesRegex(ValueError,'EXACT_BOUNDARY_CLOSURE_REQUIRED'):m.inspect(self.root)
if __name__=='__main__':unittest.main()
