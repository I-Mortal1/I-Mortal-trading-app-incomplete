"""Guarded result proof verification; synthetic in-memory signers, no live service."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_result.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
 names=sources+['receiver_result.h','receiver_bundle.h','receiver_operation.h','receiver_message.h','receiver_peers.h','receiver_peer_idle.h','provider_admission.h','registry_receipt.h','runtime_guard.h','tests/test_receiver_result.c','test_receiver_result.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-result-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-result-') as t:
  work=Path(t);run(['cc',*flags,'-fanalyzer','-c','receiver_result.c','-o',str(work/'analysis.o')])
  run(['cc',*flags,*sources,'tests/test_receiver_result.c','-lcrypto','-Wl,--wrap=clock_gettime','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  vector=subprocess.run([str(work/'runner'),'65'],env=env,capture_output=True,timeout=10)
  assert vector.returncode==0 and len(vector.stdout)==584 and not vector.stderr
  fingerprints=(vector.stdout[:32],vector.stdout[32:64]);wire=vector.stdout[64:]
  spec=importlib.util.spec_from_file_location('reference',ROOT/'tools/release-hardening/receiver_result_vectors.py');reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
  assert reference.inspect(wire,fingerprints)['authorized'] is False
  (artifact/'public-result.bin').write_bytes(wire);(artifact/'public-profile-fingerprints.bin').write_bytes(vector.stdout[:64])
  vector_sha=hashlib.sha256(wire).hexdigest()
  for iteration in range(2):
   for case in range(65):
    result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=10)
    if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_RESULT_CASE_FAILED:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1200])
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('result-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-result.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='guarded-three-key-result-proof-verification-software-only',source_sha256=pins,scenarios_per_run=65,runs=2,strict_static_analysis_passed=True,actual_c_result_reference_matched=True,public_result_sha256=vector_sha,parent_challenge_and_channel_bound=True,original_signatures_and_signed_commit_ack_required=True,distinct_root_and_approval_keys_enforced=True,identity_currentness_and_atomic_adoption_mandatory=True,post_adoption_failures_do_not_refund=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_installed=False,full_identifier_obfuscation=False,live_commit_issuer_accepted=False,durable_adoption_accepted=False,authenticated_ipc_accepted=False,opaque_lease_bridge_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
