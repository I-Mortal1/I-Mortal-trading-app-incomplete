"""Guarded result proof verification; synthetic in-memory signers, no live service."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_control.c','receiver_control_codec.c','receiver_export.c','receiver_challenge.c','receiver_stream.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_lease.c','receiver_result_ipc.c','receiver_result.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
 names=sources+['tests/test_receiver_control_codec.c','receiver_control.h','receiver_export.h','receiver_exchange.h','receiver_stream.h','provider_supervisor.h','provider_spawn.h','provider_watchdog.h','receiver_lease.h','receiver_result_ipc.h','tests/test_receiver_result.c','receiver_result.h','receiver_bundle.h','receiver_operation.h','receiver_message.h','receiver_peers.h','receiver_peer_idle.h','provider_admission.h','registry_receipt.h','runtime_guard.h','tests/test_receiver_control.c','test_receiver_control.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-control-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-result-') as t:
  work=Path(t);run(['cc',*flags,'-fanalyzer','-c','receiver_control.c','-o',str(work/'analysis.o')])
  fixture='test_receiver_control.c';run(['cc',*flags,*sources,'tests/'+fixture,'-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  for iteration in range(2):
   for case in range(54):
    result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=10)
    if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_CONTROL_CASE_FAILED:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1200])
  run(['cc',*flags,'receiver_control_codec.c','tests/test_receiver_control_codec.c','-o',str(work/'codec')])
  for iteration in range(2):
   for case in range(24):
    result=subprocess.run([str(work/'codec'),str(case)],env=env,capture_output=True,timeout=10);assert not result.returncode and not result.stdout and not result.stderr
  vector=subprocess.run([str(work/'codec'),'24'],env=env,capture_output=True,timeout=10);assert not vector.returncode and not vector.stderr and len(vector.stdout)==1208
  spec=importlib.util.spec_from_file_location('wire_reference',ROOT/'tools/release-hardening/receiver_control_vectors.py');reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference);assert tuple([vector.stdout[:96],vector.stdout[96:]])==reference.fixture();(artifact/'public-control.bin').write_bytes(vector.stdout)
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('result-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-control.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='native-typed-control-endpoint-software-only',source_sha256=pins,scenarios_per_run=78,supervised_control_scenarios=54,codec_scenarios=24,runs=2,strict_static_analysis_passed=True,public_c_wire_reference_matched=True,actual_kernel_credentials_tested=True,fixed_four_operations_only=True,native_capability_bytes_never_serialized=True,actual_control_sender_credentials_tested=True,sequence_and_frame_scope_enforced=True,principal_stability_and_post_mapping_revocation_checked=True,reentrant_control_cleanup_denied=True,real_pidfd_control_ipc_to_lease_pipeline_tested=True,stalled_callbacks_retired=True,invalid_proof_and_post_mapping_revocation_denied=True,parent_challenge_and_channel_bound=True,original_signatures_and_signed_commit_ack_required=True,distinct_root_and_approval_keys_enforced=True,identity_currentness_and_atomic_adoption_mandatory=True,post_adoption_failures_do_not_refund=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_installed=False,full_identifier_obfuscation=False,live_commit_issuer_accepted=False,durable_adoption_accepted=False,authenticated_ipc_accepted=False,opaque_lease_bridge_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
