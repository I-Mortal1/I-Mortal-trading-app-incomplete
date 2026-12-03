import importlib.util,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('fixture',Path(__file__).with_name('runtime_test_fixture.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.base=Path(self.temp.name).resolve();self.root=self.base/'source';self.root.mkdir()
        for folder in module.FOLDERS:(self.root/folder).mkdir(parents=True)
        for name in module.EXTRA:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('# public synthetic fixture\n')
        self.test=self.root/module.FOLDERS[0]/'test_public.py';self.test.write_text('# fixture\n')
    def tearDown(self):self.temp.cleanup()
    def test_unlisted_environment_model_and_operator_files_are_not_staged(self):
        for name in ['.env','operator-key.json','components/protected-account-recovery/production.py','components/local-trading-agent/protected security/model.bin']:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('SYNTHETIC_OUTSIDE_CANARY')
        target=self.base/'view';pins=module.stage(self.root,target)
        self.assertEqual(set(pins),set(module.EXTRA)|{self.test.relative_to(self.root).as_posix()})
        self.assertTrue(all('SYNTHETIC_OUTSIDE_CANARY' not in p.read_text() for p in target.rglob('*') if p.is_file()))
    def test_linked_test_source_is_rejected(self):
        outside=self.base/'outside';outside.write_text('synthetic');self.test.unlink();self.test.symlink_to(outside)
        with self.assertRaises(ValueError):module.stage(self.root,self.base/'view')
    def test_existing_or_in_project_destination_is_rejected(self):
        with self.assertRaises(ValueError):module.stage(self.root,self.root/'view')
        target=self.base/'existing';target.mkdir()
        with self.assertRaises(ValueError):module.stage(self.root,target)
    def test_oversized_test_source_is_rejected(self):
        self.test.write_bytes(b'x'*(1024*1024+1))
        with self.assertRaises(ValueError):module.stage(self.root,self.base/'view')
if __name__=='__main__':unittest.main()
