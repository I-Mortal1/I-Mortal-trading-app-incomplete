"""I_Mortal complete local broker dependency fixtures; no compilation/import."""
import importlib.util,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('I_Mortal_broker_closure',Path(__file__).with_name('python_broker_runtime_closure.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='I_Mortal-broker-closure-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        files={name:'import json\n'for name in m.MODULES}
        files.update(market_dispatch='import market_request,market_page_registry\n',
            supervisor_pipe_binding='import market_dispatch,supervisor_child_lifecycle,supervisor_request_endpoint\n',
            supervisor_request_endpoint='import market_dispatch,market_request_frame\n',
            market_request_frame='import market_request\n',
            supervisor_market_gate='import market_admission,supervisor_pipe_binding\n',
            market_journal_backend='import market_catalog_capture,market_database_mapping,market_command_mapping\n',
            market_catalog_capture='import market_catalog_review,market_journal_receiver\n')
        for name,raw in files.items():(self.root/(name+'.py')).write_text(raw)
    def test_nineteen_modules_reviewed_without_import(self):
        result=m.inspect(self.root);self.assertEqual(len(result['modules']),19)
        self.assertFalse(result['candidate_code_imported'])
    def test_missing_pipe_loop_root_denies(self):
        (self.root/'supervisor_event_loop.py').unlink()
        with self.assertRaises(FileNotFoundError):m.inspect(self.root)
    def test_credential_resolver_dependency_is_not_allowlisted(self):
        (self.root/'market_catalog_review.py').write_text('import arbitrary_credential_reader\n')
        with self.assertRaisesRegex(ValueError,'DEPENDENCY_REVIEW_REQUIRED'):m.inspect(self.root)
    def test_missing_journal_dependency_denies(self):
        (self.root/'market_journal_receiver.py').unlink()
        with self.assertRaises(FileNotFoundError):m.inspect(self.root)
    def test_dynamic_execution_denies(self):
        (self.root/'market_catalog_review.py').write_text('eval("2+2")\n')
        with self.assertRaisesRegex(ValueError,'DYNAMIC_CODE_REVIEW_REQUIRED'):m.inspect(self.root)
    def test_disconnected_capture_helper_denies(self):
        (self.root/'market_catalog_capture.py').write_text('import market_journal_receiver\n')
        with self.assertRaisesRegex(ValueError,'EXACT_BOUNDARY_CLOSURE_REQUIRED'):m.inspect(self.root)
    def test_protected_persistence_and_verifier_dependencies_denied(self):
        for dependency in ('imortal_custody','imortal_custody.session_sql_store','imortal_custody.google_snp'):
            with self.subTest(dependency=dependency):
                (self.root/'market_catalog_review.py').write_text('import '+dependency+'\n')
                with self.assertRaisesRegex(ValueError,'DEPENDENCY_REVIEW_REQUIRED'):m.inspect(self.root)
    def test_process_capability_access_denied(self):
        cases=('import os\nos.system("PUBLIC")\n',
               'import os as operating\nlaunch=operating.spawnv\n',
               'from os import system as launch\n',
               'from os import *\n',
               'import os\nlaunch=os.__dict__\n')
        for source in cases:
            with self.subTest(source=source):
                (self.root/'market_catalog_review.py').write_text(source)
                with self.assertRaisesRegex(ValueError,'PROCESS_CAPABILITY_FORBIDDEN'):m.inspect(self.root)
    def test_reflective_os_access_denied(self):
        for source in ('import os\ngetattr(os,"system")\n','import os as operating\nvars(operating)\n'):
            with self.subTest(source=source):
                (self.root/'market_catalog_review.py').write_text(source)
                with self.assertRaisesRegex(ValueError,'REFLECTIVE_OS_CAPABILITY_FORBIDDEN'):m.inspect(self.root)
    def test_missing_owned_endpoint_denies(self):
        (self.root/'supervisor_request_endpoint.py').unlink()
        with self.assertRaises(FileNotFoundError):m.inspect(self.root)
    def test_missing_frame_parser_denies(self):
        (self.root/'market_request_frame.py').unlink()
        with self.assertRaises(FileNotFoundError):m.inspect(self.root)
    def test_disconnected_owned_endpoint_denies(self):
        (self.root/'supervisor_pipe_binding.py').write_text('import market_dispatch,supervisor_child_lifecycle\n')
        with self.assertRaisesRegex(ValueError,'EXACT_BOUNDARY_CLOSURE_REQUIRED'):m.inspect(self.root)
if __name__=='__main__':unittest.main()
