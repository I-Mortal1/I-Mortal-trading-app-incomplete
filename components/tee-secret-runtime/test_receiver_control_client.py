"""Guarded result proof verification; synthetic in-memory signers, no live service."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_control_client.c','receiver_control_client_codec.c','receiver_control.c','receiver_control_codec.c','receiver_export.c','receiver_challenge.c','receiver_stream.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_lease.c','receiver_result_ipc.c','receiver_result.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
 names=sources+['tests/test_receiver_control_client_server.c','tests/test_receiver_control_client_codec.c','receiver_control_client.h','receiver_control.h','receiver_export.h','receiver_exchange.h','receiver_stream.h','provider_supervisor.h','provider_spawn.h','provider_watchdog.h','receiver_lease.h','receiver_result_ipc.h','tests/test_receiver_result.c','receiver_result.h','receiver_bundle.h','receiver_operation.h','receiver_message.h','receiver_peers.h','receiver_peer_idle.h','provider_admission.h','registry_receipt.h','runtime_guard.h','tests/test_receiver_control_client.c','test_receiver_control_client.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-control-client-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-result-') as t:
  work=Path(t);run(['cc',*flags,'-fanalyzer','-c','receiver_control_client.c','-o',str(work/'analysis.o')])
  integration_cases=[0,1,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,44,45,46,47,48,49,50,51,52,53]
  for fixture,cases in [('test_receiver_control_client.c',list(range(60))),('test_receiver_control_client_server.c',integration_cases)]:
   wrappers=['-Wl,--wrap=clock_gettime','-Wl,--wrap=send']+(['-Wl,--wrap=recvmsg'] if fixture.endswith('_client.c') else [])
   run(['cc',*flags,*sources,'tests/'+fixture,'-lcrypto',*wrappers,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
   for iteration in range(2):
    for case in cases:
     result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=10)
     if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_CONTROL_CLIENT_CASE_FAILED:{fixture}:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1200])
  run(['cc',*flags,'receiver_control_codec.c','receiver_control_client_codec.c','tests/test_receiver_control_client_codec.c','-o',str(work/'codec')])
  for iteration in range(2):
   for case in range(40):
    result=subprocess.run([str(work/'codec'),str(case)],env=env,capture_output=True,timeout=10);assert not result.returncode and not result.stdout and not result.stderr
  vector=subprocess.run([str(work/'codec'),'40'],env=env,capture_output=True,timeout=10);assert not vector.returncode and not vector.stderr
  spec=importlib.util.spec_from_file_location('wire_reference',ROOT/'tools/release-hardening/receiver_control_vectors.py');reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference);q,r=reference.fixture();assert json.loads(vector.stdout)==reference.inspect(r,q);(artifact/'public-client-projection.json').write_bytes(vector.stdout)
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('result-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-control-client.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='native-response-authenticating-control-client-software-only',source_sha256=pins,scenarios_per_run=129,supervised_client_scenarios=60,real_server_integration_scenarios=29,codec_scenarios=40,runs=2,strict_static_analysis_passed=True,actual_kernel_credentials_tested=True,fixed_four_operations_only=True,native_capability_bytes_never_serialized=True,actual_response_sender_credentials_tested=True,sequence_and_frame_scope_enforced=True,reply_principal_stability_expiry_and_post_receive_revocation_checked=True,expiry_capped_by_both_original_start_times=True,reentrant_control_cleanup_denied=True,real_pidfd_client_and_public_reply_fixture_tested=True,both_guarded_native_endpoints_integrated=True,public_c_decoder_matches_independent_reference=True,stalled_callbacks_retired=True,invalid_proof_and_post_mapping_revocation_denied=True,parent_challenge_and_channel_bound=True,original_signatures_and_signed_commit_ack_required=True,distinct_root_and_approval_keys_enforced=True,mandatory_measured_peer_currentness_port=True,release_ack_distinct_from_local_close=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_installed=False,full_identifier_obfuscation=False,live_commit_issuer_accepted=False,durable_adoption_accepted=False,authenticated_ipc_accepted=False,opaque_lease_bridge_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
