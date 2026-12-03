"""I_Mortal offline replay pair tampering and fail-closed regression tests."""
import hashlib,importlib.util,json,os,tempfile,unittest
from pathlib import Path
from unittest import mock
spec=importlib.util.spec_from_file_location('replay_pair_preflight',Path(__file__).with_name('replay_pair_preflight.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class PairTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve();self.source='components/public.c';self.write(self.source,b'public source\n');self.pin=hashlib.sha256(b'public source\n').hexdigest();self.docs={};self.plans=('deployment/native.json','deployment/go.json');zero='a'*64;flags=dict(production_ready=False,live_signing_enabled=False,full_identifier_obfuscation=False,production_entrypoint=None)
  native_files={'f'+str(i):dict(size=1,mode=0o444,sha256=zero)for i in range(1156)};native_files['build-inputs/native/staged-replay-decision-v1-core.a']=dict(size=1,mode=0o444,sha256=zero)
  names=['imortal.local/staged-replay-store','golang.org/x/sys/unix']+['standard/pkg'+str(i)for i in range(95)];packages={n:dict(sha256=zero,imports=['unsafe'] if i==0 else [],standard=i>1)for i,n in enumerate(names)};go_files={'build-inputs/go/linux-amd64/'+n+'.a':dict(size=1,mode=0o444,sha256=zero)for n in names}
  native=dict(flags,protocol='imortal-receiver-multi-root-candidate-v1',files=native_files,required_roles={'native_staged_replay_build_archive':dict(path='build-inputs/native/staged-replay-decision-v1-core.a',sha256=zero)},input_sha256={self.source:self.pin});go=dict(flags,protocol='imortal-staged-replay-go-build-input-v1',target='linux-amd64-v1-cgo0',files=go_files,packages=packages,compiler_intrinsics=['unsafe'],input_sha256={self.source:self.pin})
  for kind,manifest,plan in [('native',native,self.plans[0]),('go',go,self.plans[1])]:
   image='artifacts/'+kind+'/image.squashfs';self.write(image,b'hsqs'+kind.encode());manifest_path='artifacts/'+kind+'/manifest.json';review_path='artifacts/'+kind+'/review.json';self.docs[manifest_path]=manifest
   review=dict(flags,input_sha256={self.source:self.pin},image_sha256=self.hash(image),manifest_sha256='',two_images_identical=True,two_full_readbacks_verified=True)
   if kind=='native':review.update(two_archives_identical=True,production_launcher_linked=False,native_archive_sha256=zero,files_verified=1157)
   else:review.update(all_dependency_archives_reproducible=True,go_module_verify_passed=True,ambient_go_environment_disabled=True,workspace_overrides_disabled=True,production_service_executable_packaged=False,first_party_archive_sha256=zero,package_archives=97)
   self.docs[review_path]=review;self.docs[plan]=dict(flags,candidate=image,image_sha256=self.hash(image),manifest=manifest_path,manifest_sha256='',software_evidence=review_path,native_archive_sha256=zero)
  self.flush()
 def write(self,n,data):p=self.root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
 def hash(self,n):return hashlib.sha256((self.root/n).read_bytes()).hexdigest()
 def flush(self):
  for kind,plan in [('native',self.plans[0]),('go',self.plans[1])]:
   p=self.docs[plan];self.write(p['manifest'],json.dumps(self.docs[p['manifest']]).encode());h=self.hash(p['manifest']);p['manifest_sha256']=h;self.docs[p['software_evidence']]['manifest_sha256']=h;self.write(p['software_evidence'],json.dumps(self.docs[p['software_evidence']]).encode());self.write(plan,json.dumps(p).encode())
 def denied(self):
  with self.assertRaises((m.Denied,OSError)):m.validate(self.root,self.plans)
 def test_consistent_pair_never_authorizes(self):
  r=m.validate(self.root,self.plans);self.assertTrue(r['candidate_pair_integrity_consistent']);self.assertFalse(r['production_installation_allowed']);self.assertFalse(r['production_ready']);self.assertFalse(r['live_signing_enabled'])
 def test_image_tamper(self):self.write('artifacts/go/image.squashfs',b'changed');self.denied()
 def test_source_tamper(self):self.write(self.source,b'changed');self.denied()
 def test_manifest_tamper_without_rebinding(self):self.write('artifacts/go/manifest.json',b'{}');self.denied()
 def test_missing_hash(self):del self.docs[self.plans[0]]['image_sha256'];self.flush();self.denied()
 def test_missing_manifest_hash(self):self.flush();d=self.docs[self.plans[0]];del d['manifest_sha256'];self.write(self.plans[0],json.dumps(d).encode());self.denied()
 def test_production_flag(self):self.docs[self.plans[0]]['production_ready']=True;self.flush();self.denied()
 def test_false_like_integer_not_boolean(self):self.docs[self.plans[1]]['live_signing_enabled']=0;self.flush();self.denied()
 def test_duplicate_json_field(self):p=self.root/self.plans[0];p.write_text(p.read_text()[:-1]+',"production_ready":false}');self.denied()
 def test_external_path(self):self.docs[self.plans[0]]['candidate']='../outside';self.flush();self.denied()
 def test_secret_path(self):self.docs[self.plans[0]]['candidate']='artifacts/secrets/key';self.flush();self.denied()
 def test_missing_dependency(self):self.docs['artifacts/go/manifest.json']['packages']['imortal.local/staged-replay-store']['imports']=['missing/package'];self.flush();self.denied()
 def test_duplicate_import(self):self.docs['artifacts/go/manifest.json']['packages']['imortal.local/staged-replay-store']['imports']=['unsafe','unsafe'];self.flush();self.denied()
 def test_removed_archive(self):self.docs['artifacts/go/manifest.json']['files'].pop('build-inputs/go/linux-amd64/golang.org/x/sys/unix.a');self.flush();self.denied()
 def test_mismatched_archive_hash(self):self.docs['artifacts/go/manifest.json']['packages']['imortal.local/staged-replay-store']['sha256']='b'*64;self.flush();self.denied()
 def test_architecture_mismatch(self):self.docs['artifacts/go/manifest.json']['target']='darwin-arm64';self.flush();self.denied()
 def test_unreviewed_build(self):self.docs['artifacts/go/review.json']['workspace_overrides_disabled']=False;self.flush();self.denied()
 def test_executable_substitution(self):self.docs['artifacts/go/review.json']['production_service_executable_packaged']=True;self.flush();self.denied()
 def test_native_archive_substitution(self):self.docs[self.plans[0]]['native_archive_sha256']='b'*64;self.flush();self.denied()
 def test_boolean_file_size(self):self.docs['artifacts/go/manifest.json']['files']['build-inputs/go/linux-amd64/golang.org/x/sys/unix.a']['size']=True;self.flush();self.denied()
 def test_bad_report_count(self):self.docs['artifacts/native/review.json']['files_verified']=0;self.flush();self.denied()
 def test_hardlinked_source(self):os.link(self.root/self.source,self.root/'components/alias.c');self.denied()
 def test_credential_like_paths(self):
  for name in ['artifacts/.env.production','components/.ENV.local','artifacts/wallet.key','artifacts/cert.p12','artifacts/cert.pfx','components/id_ed25519','components/id_rsa']:
   self.docs[self.plans[0]]['candidate']=name;self.flush();self.denied()
 def test_control_characters_in_path(self):
  for name in ['artifacts/file\x00','artifacts/file\nname','artifacts/file\x7f']:
   self.docs[self.plans[0]]['candidate']=name;self.flush();self.denied()
 def test_substituted_open_denied_before_content_read(self):
  alternate=self.root/'artifacts/alternate';alternate.write_bytes(b'public substitution sentinel')
  real_open=m.os.open;real_fdopen=m.os.fdopen
  def substituted(path,flags,*args,**kwargs):
   return real_open(alternate if Path(path)==self.root/self.plans[0] else path,flags,*args,**kwargs)
  with mock.patch.object(m.os,'open',side_effect=substituted),mock.patch.object(m.os,'fdopen',wraps=real_fdopen)as reader:
   self.denied();reader.assert_not_called()
 def test_missing_source(self):(self.root/self.source).unlink();self.denied()
if __name__=='__main__':unittest.main()
