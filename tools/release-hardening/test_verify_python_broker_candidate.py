"""I_Mortal public candidate schema fixtures; no extension loading."""
import copy,importlib.util,json,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('verify',Path(__file__).with_name('verify_python_broker_candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        names=m.closure_tool.MODULES
        self.closure=dict(modules=list(names),imports={n:[] for n in names},source_sha256={n+'.py':'a'*64 for n in names})
        self.row=dict(title='I_Mortal public synthetic schema fixture',
            files={n+m.SUFFIX:dict(sha256='b'*64,size=64) for n in names},
            first_party_import_graph=self.closure['imports'],first_party_source_sha256=self.closure['source_sha256'],
            elf_needed={n:['libc.so.6'] for n in names},first_party_module_closure_native_only=True,
            software_checks_before_strip=241,software_checks_after_strip=241,compiler_warnings=0,
            platform_acceptance={p:False for p in m.PLATFORMS},**{k:False for k in m.FLAGS})

    def test_exact_schema(self):self.assertTrue(m.validate_profile(self.row,self.closure))
    def test_approval_or_integer_false_claims_deny(self):
        for key in m.FLAGS:
            for value in (True,0):
                row=copy.deepcopy(self.row);row[key]=value
                with self.subTest(key=key,value=value),self.assertRaises(ValueError):m.validate_profile(row,self.closure)
    def test_missing_platform_denies(self):
        del self.row['platform_acceptance']['ios']
        with self.assertRaises(ValueError):m.validate_profile(self.row,self.closure)
    def test_stale_source_or_graph_denies(self):
        for field in ('first_party_import_graph','first_party_source_sha256'):
            row=copy.deepcopy(self.row);row[field]={}
            with self.subTest(field=field),self.assertRaises(ValueError):m.validate_profile(row,self.closure)
    def test_extra_plaintext_or_wrong_abi_denies(self):
        for name in ('supervisor_market_gate.py','supervisor_market_gate.cpython-314-x86_64-linux-gnu.so'):
            row=copy.deepcopy(self.row);row['files'][name]=dict(sha256='b'*64,size=64)
            with self.subTest(name=name),self.assertRaises(ValueError):m.validate_profile(row,self.closure)
    def test_invalid_counts_denied(self):
        for value in (True,0,4097):
            row=copy.deepcopy(self.row);row['software_checks_after_strip']=value
            with self.subTest(value=value),self.assertRaises(ValueError):m.validate_profile(row,self.closure)
    def test_unknown_native_dependency_denied(self):
        self.row['elf_needed']['market_admission'].append('unreviewed.so')
        with self.assertRaises(ValueError):m.validate_profile(self.row,self.closure)
    def test_boolean_size_denied(self):
        next(iter(self.row['files'].values()))['size']=True
        with self.assertRaises(ValueError):m.validate_profile(self.row,self.closure)

if __name__=='__main__':unittest.main()
