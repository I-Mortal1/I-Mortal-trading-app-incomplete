"""I_Mortal public candidate tampering regression; no key or signer calls."""
from pathlib import Path
import importlib.util,json,tempfile,unittest
s=importlib.util.spec_from_file_location('I_Mortal_retirement_checks',Path(__file__).with_name('verify_native_retirement.py'))
q=importlib.util.module_from_spec(s);s.loader.exec_module(q)
class Candidate(unittest.TestCase):
    def setUp(self):
        load=lambda n:json.loads((q.v.ROOT/n).read_text())
        self.old=load(q.v.NEW+'/manifest.json');self.new=load(q.NEW+'/manifest.json')
        self.archives=load(q.ARCHIVES+'/manifest.json');self.review=load(q.NEW+'/build-review.json')
    def check(self):return q.validate_metadata(self.old,self.new,self.archives,self.review)
    def denied(self):
        with self.assertRaises(q.v.Denied):self.check()
    def test_real_metadata(self):self.assertEqual(self.check()['preserved_files'],1348)
    def test_missing_file(self):self.new['files'].pop(next(iter(self.new['files'])));self.denied()
    def test_unrelated_file_modified(self):
        n=next(n for n in self.new['files'] if n not in q.CHANGED)
        self.new['files'][n]['sha256']='0'*64;self.denied()
    def test_missing_archive_renewal(self):
        n=next(iter(q.CHANGED));self.new['files'][n]=self.old['files'][n];self.denied()
    def test_archive_mismatch(self):self.archives['files'][next(iter(q.CHANGED))]['sha256']='0'*64;self.denied()
    def test_unsafe_file_mode(self):self.new['files'][next(iter(self.new['files']))]['mode']=0o777;self.denied()
    def test_false_like_production_flag(self):self.new['production_ready']=0;self.denied()
    def test_live_signing(self):self.new['live_signing_enabled']=True;self.denied()
    def test_release_approval(self):self.new['release_approved']=True;self.denied()
    def test_entrypoint(self):self.new['production_entrypoint']='service';self.denied()
    def test_role_hash(self):self.new['required_roles']['native_authority_build_archive']['sha256']='0'*64;self.denied()
    def test_extra_manifest_field(self):self.new['accepted']=True;self.denied()
    def test_revision_image(self):self.new['native_retirement_revision']['source_image_sha256']='0'*64;self.denied()
    def test_stale_source(self):
        n=next(iter(q.DRIFT));self.new['input_sha256'][n]=self.old['input_sha256'][n];self.denied()
    def test_source_omitted(self):self.new['input_sha256'].pop(next(iter(q.DRIFT)));self.denied()
    def test_extra_source(self):self.new['input_sha256']['components/unreviewed.py']='0'*64;self.denied()
    def test_installed(self):self.review['installed']=True;self.denied()
    def test_device_acceptance(self):self.review['all_five_platforms_accepted']=True;self.denied()
    def test_no_reproducibility(self):self.review['two_images_identical']=False;self.denied()
    def test_incorrect_build_image(self):self.review['image_sha256']='0'*64;self.denied()
    def test_incorrect_build_count(self):self.review['preserved_files']=1347;self.denied()
    def test_missing_baseline_proof(self):self.archives['baseline_symbol_coverage_complete']=False;self.denied()
    def test_go_graph_modified(self):self.new['go_authority_dependency_closure']['entry_package']='other';self.denied()
    def test_duplicate_json(self):
        with self.assertRaises(q.v.Denied):q.v.document(b'{"a":1,"a":2}')
    def test_nonfinite_json(self):
        with self.assertRaises(q.v.Denied):q.v.document(b'{"a":NaN}')
    def test_secret_path_denied(self):
        for n in ('components/.env','artifacts/private-review/x','components/key.p12','../x'):
            with self.subTest(path=n),self.assertRaises(q.v.Denied):q.v.public_path(q.v.ROOT,n)
    def test_altered_file_bytes_denied(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();(root/'artifacts').mkdir();(root/'artifacts/public.txt').write_bytes(b'changed')
            with self.assertRaises(q.v.Denied):q.v.read_public(root,'artifacts/public.txt','0'*64)
if __name__=='__main__':unittest.main()
