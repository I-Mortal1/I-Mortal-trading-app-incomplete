"""I_Mortal public V2 pair tampering tests; no signer or service calls."""
from pathlib import Path
import importlib.util,json,unittest
s=importlib.util.spec_from_file_location('I_Mortal_pair_v2',Path(__file__).with_name('verify_tls_clock_pair_v2.py'));p=importlib.util.module_from_spec(s);s.loader.exec_module(p)
class Pair(unittest.TestCase):
    def setUp(self):
        self.native=json.loads((p.v.ROOT/p.v.NEW/'manifest.json').read_text())
        self.replay=json.loads((p.v.ROOT/p.REPLAY/'manifest.json').read_text())
        self.review=json.loads((p.v.ROOT/p.REPLAY/'build-review.json').read_text())
    def check(self):return p.validate_metadata(self.native,self.replay,self.review)
    def denied(self):
        with self.assertRaises(p.v.Denied):self.check()
    def test_actual_pair_metadata(self):
        result=self.check();self.assertEqual(result['shared_dependency_archives'],96);self.assertEqual(result['shared_source_inputs'],25)
    def test_wrong_native_protocol(self):self.native['protocol']='imortal-receiver-multi-root-candidate-v1';self.denied()
    def test_wrong_replay_target(self):self.replay['target']='linux-arm64-v1-cgo0';self.denied()
    def test_missing_archive(self):self.replay['files'].pop(next(iter(self.replay['files'])));self.denied()
    def test_first_party_review_mismatch(self):self.review['first_party_archive_sha256']='0'*64;self.denied()
    def test_native_core_mismatch(self):self.native['required_roles']['native_staged_replay_build_archive']['sha256']='0'*64;self.denied()
    def test_false_like_flag(self):self.native['live_signing_enabled']=0;self.denied()
    def test_replay_ready(self):self.replay['production_ready']=True;self.denied()
    def test_review_entrypoint_added(self):self.review['production_entrypoint']=None;self.denied()
    def test_executable_packaged(self):self.review['production_service_executable_packaged']=True;self.denied()
    def test_shared_archive_mismatch(self):
        n=next(n for n in self.replay['packages'] if n!=p.FIRST)
        self.replay['packages'][n]['sha256']='0'*64;self.replay['files'][p.v.PREFIX+n+'.a']['sha256']='0'*64
        with self.assertRaisesRegex(p.v.Denied,'^SHARED_DEPENDENCY_ARCHIVES_REQUIRED$'):self.check()
    def test_shared_source_mismatch(self):
        n=next(n for n in self.replay['input_sha256'] if n in self.native['input_sha256']);self.replay['input_sha256'][n]='0'*64;self.denied()
    def test_cycle(self):
        self.replay['packages'][p.FIRST]['imports']=[p.FIRST]
        with self.assertRaisesRegex(p.v.Denied,'^REPLAY_IMPORT_CYCLE_DENIED$'):self.check()
    def test_unknown_import(self):self.replay['packages'][p.FIRST]['imports']=['not-packaged'];self.denied()
    def test_duplicate_import(self):self.replay['packages'][p.FIRST]['imports']=['unsafe','unsafe'];self.denied()
    def test_reproducibility_missing(self):self.review.pop('all_dependency_archives_reproducible');self.denied()
    def test_boolean_archive_count(self):self.review['package_archives']=True;self.denied()
    def test_bad_source_hash(self):self.replay['input_sha256'][next(iter(self.replay['input_sha256']))]='BAD';self.denied()
if __name__=='__main__':unittest.main()

