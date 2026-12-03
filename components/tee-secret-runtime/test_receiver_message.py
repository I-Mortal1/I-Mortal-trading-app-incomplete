"""Guarded public-key receiver verification; synthetic in-memory signing fixtures."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 names=['receiver_message.c','receiver_message.h','provider_admission.c','provider_admission.h','runtime_guard.c','runtime_guard.h','tests/test_receiver_message.c','test_receiver_message.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 spec=importlib.util.spec_from_file_location('vectors',ROOT/'tools/release-hardening/receiver_message_vectors.py');vectors=importlib.util.module_from_spec(spec);spec.loader.exec_module(vectors);golden=vectors.vectors()
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3']
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,check=True,timeout=60)
 artifact=ROOT/'artifacts/receiver-message-authority-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-message-') as t:
  work=Path(t)
  for source in ['receiver_message.c','provider_admission.c']:run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
  run(['cc',*flags,'-DEXPECTED_ROLE1="'+golden[0]+'"','-DEXPECTED_ROLE2="'+golden[1]+'"','receiver_message.c','provider_admission.c','runtime_guard.c','tests/test_receiver_message.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  logs=[]
  for iteration in range(2):
   result=run([str(work/'runner')]);assert result.stdout.strip()=='48 receiver-message verification scenarios passed';logs.append(result.stdout)
  (artifact/'native-tests.log').write_text(''.join(logs))
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in ['receiver_message.c','provider_admission.c']:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('message-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-message.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='guarded-public-key-message-proof-verification-software-only',source_sha256=pins,scenarios_per_run=48,runs=2,strict_static_analysis_passed=True,golden_public_request_digests=golden,synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,full_identifier_obfuscation=False,independent_authorities_deployed=False,durable_nonce_accepted=False,attestation_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
