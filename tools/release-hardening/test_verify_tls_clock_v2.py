"""I_Mortal V2 tamper denials; public metadata and temporary files only."""
import importlib.util,json,os,tempfile,unittest
from pathlib import Path
s=importlib.util.spec_from_file_location('I_Mortal_v2_verify',Path(__file__).with_name('verify_tls_clock_v2.py'));v=importlib.util.module_from_spec(s);s.loader.exec_module(v)
class Metadata(unittest.TestCase):
    def setUp(self):
        self.base=json.loads((v.ROOT/v.BASE/'manifest.json').read_text());self.closure=json.loads((v.ROOT/v.CLOSURE/'manifest.json').read_text());self.native=json.loads((v.ROOT/v.NEW/'manifest.json').read_text())
    def check(self):return v.validate_metadata(self.base,self.closure,self.native)
    def denied(self):
        with self.assertRaises(v.Denied):self.check()
    def test_valid_metadata(self):self.assertEqual(self.check()['files_verified'],1350)
    def test_v1_not_v2(self):self.native['protocol']='imortal-receiver-multi-root-candidate-v1';self.denied()
    def test_enabled(self):self.native['production_ready']=True;self.denied()
    def test_false_like_integer(self):self.native['live_signing_enabled']=0;self.denied()
    def test_missing_entrypoint_field(self):self.native.pop('production_entrypoint');self.denied()
    def test_unknown_manifest_field(self):self.native['automatic_approval']=True;self.denied()
    def test_changed_empty_directories(self):self.native['empty_directories']=['unreviewed'];self.denied()
    def test_missing_file(self):self.native['files'].pop(next(iter(self.native['files'])));self.denied()
    def test_preserved_file_tamper(self):
        n=next(n for n in self.base['files'] if n!=v.LEGACY);self.native['files'][n]['sha256']='0'*64;self.denied()
    def test_dependency_file_tamper(self):self.native['files'][v.PREFIX+v.CHANNEL+'.a']['sha256']='0'*64;self.denied()
    def test_compatibility_mismatch(self):self.native['files'][v.LEGACY]['sha256']='0'*64;self.denied()
    def test_graph_missing(self):self.native.pop('go_authority_dependency_closure');self.denied()
    def change_imports(self,name,imports):
        self.native['go_authority_dependency_closure']['packages'][name]['imports']=imports
        self.closure['packages'][name]['imports']=list(imports)
    def test_unknown_import(self):self.change_imports(v.AUTHORITY,['not-packaged']);self.denied()
    def test_duplicate_imports(self):self.change_imports(v.AUTHORITY,['unsafe','unsafe']);self.denied()
    def test_cycle(self):
        self.change_imports(v.AUTHORITY,[v.CHANNEL]);self.change_imports(v.CHANNEL,[v.AUTHORITY])
        with self.assertRaisesRegex(v.Denied,'^IMPORT_CYCLE_DENIED$'):self.check()
    def test_role_tamper(self):self.native['required_roles']['go_channel_dependency_archive']['sha256']='0'*64;self.denied()
    def test_extra_source_drift(self):
        n=next(n for n in self.base['input_sha256'] if n!=v.SOURCE);self.native['input_sha256'][n]='0'*64;self.denied()
    def test_missing_source_pin(self):self.native['input_sha256'].pop(v.SOURCE);self.denied()
    def test_budget_revision_cannot_be_omitted(self):
        name='components/tee-channel/server_handshake_budget.go'
        self.native['input_sha256'][name]=self.base['input_sha256'][name]
        self.closure['input_sha256'][name]=self.base['input_sha256'][name]
        self.denied()
    def test_generic_tls_revision_cannot_be_omitted(self):
        name='components/provider-bridge-authority/network.go'
        self.native['input_sha256'][name]=self.base['input_sha256'][name]
        self.closure['input_sha256'][name]=self.base['input_sha256'][name]
        self.denied()
    def test_control_tls_revision_cannot_be_omitted(self):
        name='components/provider-bridge-authority/control_host_network_frame.go'
        self.native['input_sha256'][name]=self.base['input_sha256'][name]
        self.closure['input_sha256'][name]=self.base['input_sha256'][name]
        self.denied()
    def test_tls_clock_source_cannot_be_removed(self):
        name='components/provider-bridge-authority/network_tls_clock.go'
        self.native['input_sha256'].pop(name)
        self.closure['input_sha256'].pop(name)
        self.denied()
    def test_boolean_file_mode(self):self.native['files'][v.LEGACY]['mode']=True;self.denied()
class Reader(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve();self.file=self.root/'components/public.txt';self.file.parent.mkdir();self.file.write_bytes(b'public marker')
    def test_stable_read(self):self.assertEqual(v.read_public(self.root,'components/public.txt')[0],b'public marker')
    def test_hash_tamper(self):
        with self.assertRaises(v.Denied):v.read_public(self.root,'components/public.txt','0'*64)
    def test_paths(self):
        for n in ('.','../public','components/../public','components/.env','components/a.key','C:/public','/public','components/a\nfile','components/protected security/file'):
            with self.subTest(n=n),self.assertRaises(v.Denied):v.read_public(self.root,n)
    def test_hardlink(self):
        os.link(self.file,self.root/'components/link.txt')
        with self.assertRaises(v.Denied):v.read_public(self.root,'components/public.txt')
    def test_directory(self):
        with self.assertRaises(v.Denied):v.read_public(self.root,'components')
    def test_duplicate_json(self):
        with self.assertRaisesRegex(v.Denied,'^DUPLICATE_FIELD$'):v.document(b'{"a":1,"a":2}')
    def test_nonfinite(self):
        with self.assertRaises(v.Denied):v.document(b'{"a":NaN}')
    def test_nonobject(self):
        with self.assertRaises(v.Denied):v.document(b'[]')
    def test_size_limit(self):
        with self.assertRaises(v.Denied):v.read_public(self.root,'components/public.txt',maximum=1)
if __name__=='__main__':unittest.main()

