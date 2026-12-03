"""I_Mortal public production-layout contract fixtures; no runtime/image build."""
import copy
import unittest
import plan_python_broker_root as p

class Tests(unittest.TestCase):
    def setUp(self):
        self.row=dict(sha256='a'*64,size=64,mode=0o555)
        paths=('opt/imortal-python31216/bin/python3.12','opt/imortal-python31216/lib/libpython3.12.so.1.0',
          'lib64/ld-linux-x86-64.so.2','lib/x86_64-linux-gnu/libc.so.6',
          'opt/imortal-python31216/lib/python3.12/LICENSE.txt','opt/imortal-broker/market_request'+p.SUFFIX)
        self.image=dict(files={name:dict(self.row) for name in paths},empty_directories=[*p.EMPTY,'test'])
        self.broker=dict(files={name+p.SUFFIX:dict(sha256='b'*64,size=64) for name in p.closure.MODULES})
    def test_exact_eight_root_layout_without_test(self):
        result=p.plan(self.image,self.broker)
        self.assertEqual(set(result['root_entries']),p.ROOTS)
        self.assertEqual(len(result['root_entries']),8)
        self.assertNotIn('test',result['empty_directories'])
        self.assertEqual(result['current_broker_members'],17)
        self.assertTrue(all(row['mode']==0o444 for name,row in result['files'].items() if name.startswith('opt/imortal-broker/')))
    def test_new_or_disguised_fixture_members_denied(self):
        for name in ('test/probe.py','opt/imortal-python31216/lib/python3.12/tests/probe.py',
                     'opt/imortal-broker/test_probe'+p.SUFFIX,'opt/other/main.py'):
            image=copy.deepcopy(self.image);image['files'][name]=dict(self.row)
            with self.subTest(name=name),self.assertRaises(ValueError):p.plan(image,self.broker)
    def test_bad_paths_denied(self):
        for name in ('opt/imortal-python31216/../x','opt/imortal-python31216//x',
                     'opt/imortal-python31216/./x','/opt/imortal-python31216/x'):
            image=copy.deepcopy(self.image);image['files'][name]=dict(self.row)
            with self.subTest(name=name),self.assertRaises(ValueError):p.plan(image,self.broker)
    def test_writable_and_boolean_modes_denied(self):
        for mode in (0o644,0o777,True):
            image=copy.deepcopy(self.image);image['files'][next(iter(image['files']))]['mode']=mode
            with self.subTest(mode=mode),self.assertRaises(ValueError):p.plan(image,self.broker)
    def test_missing_or_plaintext_broker_denied(self):
        broker=copy.deepcopy(self.broker);broker['files'].pop(next(iter(broker['files'])))
        with self.assertRaises(ValueError):p.plan(self.image,broker)
        broker=copy.deepcopy(self.broker);broker['files']['market_request.py']={'sha256':'a'*64,'size':64}
        with self.assertRaises(ValueError):p.plan(self.image,broker)
    def test_extra_or_missing_root_directories_denied(self):
        for empty in ([*p.EMPTY,'test','home'],list(p.EMPTY),[*p.EMPTY,'test','test']):
            image=copy.deepcopy(self.image);image['empty_directories']=empty
            with self.subTest(empty=empty),self.assertRaises(ValueError):p.plan(image,self.broker)
    def test_file_directory_collision_denied(self):
        image=copy.deepcopy(self.image);image['files']['opt/imortal-python31216/lib']=dict(self.row)
        with self.assertRaises(ValueError):p.plan(image,self.broker)
    def test_required_loader_missing_denied(self):
        image=copy.deepcopy(self.image);del image['files']['lib64/ld-linux-x86-64.so.2']
        with self.assertRaises(ValueError):p.plan(image,self.broker)
    def test_empty_standard_library_package_marker_only(self):
        image=copy.deepcopy(self.image)
        row=dict(sha256=p.hashlib.sha256(b'').hexdigest(),size=0,mode=0o444)
        image['files']['opt/imortal-python31216/lib/python3.12/urllib/__init__.py']=row
        p.plan(image,self.broker)
        for name in ('opt/imortal-python31216/bin/empty','lib64/empty.so'):
            bad=copy.deepcopy(self.image);bad['files'][name]=dict(row)
            with self.subTest(name=name),self.assertRaises(ValueError):p.plan(bad,self.broker)
    def test_plan_does_not_modify_inputs_or_claim_acceptance(self):
        before=copy.deepcopy((self.image,self.broker));result=p.plan(self.image,self.broker)
        self.assertEqual((self.image,self.broker),before)
        for flag in ('image_assembled','content_or_provenance_accepted','native_root_policy_runtime_verified',
                     'independent_bootstrap_accepted','production_ready','live_signing_enabled'):
            self.assertIs(result[flag],False)
if __name__=='__main__':unittest.main()
