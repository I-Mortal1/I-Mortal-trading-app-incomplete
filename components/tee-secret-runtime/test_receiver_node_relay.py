"""Guarded result proof verification; synthetic in-memory signers, no live service."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_node_relay.c','receiver_control_client.c','receiver_control_client_codec.c','receiver_control.c','receiver_control_codec.c','receiver_export.c','receiver_challenge.c','receiver_stream.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_lease.c','receiver_result_ipc.c','receiver_result.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
 names=sources+['receiver_node_relay.h','receiver_control_client.h','receiver_control.h','receiver_export.h','receiver_exchange.h','receiver_stream.h','provider_supervisor.h','provider_spawn.h','provider_watchdog.h','receiver_lease.h','receiver_result_ipc.h','tests/test_receiver_result.c','receiver_result.h','receiver_bundle.h','receiver_operation.h','receiver_message.h','receiver_peers.h','receiver_peer_idle.h','provider_admission.h','registry_receipt.h','runtime_guard.h','tests/test_receiver_node_relay.c','test_receiver_node_relay.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-node-relay-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-result-') as t:
  work=Path(t);run(['cc',*flags,'-fanalyzer','-c','receiver_node_relay.c','-o',str(work/'analysis.o')])
  helper=ROOT/'components/local-trading-agent/tests/native-node-relay-peer.mjs'
  extra_names=['components/local-trading-agent/src/model-receiver-native-driver.mjs','components/local-trading-agent/src/model-receiver-lease-bridge.mjs','components/local-trading-agent/tests/native-node-relay-peer.mjs'];extra_pins={n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in extra_names}
  transformed=ROOT/'artifacts/receiver-node-driver-20261102/linux/model-receiver-native-driver.mjs';transformed_pin=hashlib.sha256(transformed.read_bytes()).hexdigest()
  assert json.loads((transformed.parent/'review.json').read_text())['transformed_sha256']==transformed_pin
  for profile,entry in [('source','source'),('transformed',transformed.as_uri())]:
   run(['cc',*flags,'-DIMORTAL_NODE_TEST_PATH='+json.dumps(str(helper)),'-DIMORTAL_NATIVE_DRIVER_ENTRY='+json.dumps(entry),*sources,'tests/test_receiver_node_relay.c','-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
   for iteration in range(2):
    for case in range(26):
     result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=20)
     if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'NODE_RELAY_CASE_FAILED:{profile}:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1600])
  assert hashlib.sha256(transformed.read_bytes()).hexdigest()==transformed_pin
  assert extra_pins=={n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in extra_names}
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('result-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-node-relay.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='actual-node-driver-native-relay-control-server-software-only',source_sha256=pins,scenarios_per_run=26,actual_node_cases=18,malformed_native_writer_cases=8,extra_source_sha256=extra_pins,runs=2,runtime_profiles=2,total_native_runs=104,actual_node_runs=72,malformed_native_writer_runs=32,transformed_driver_sha256=transformed_pin,transformed_driver_real_native_pipeline_tested=True,strict_static_analysis_passed=True,actual_kernel_credentials_tested=True,fixed_four_operations_only=True,native_capability_bytes_never_serialized=True,actual_response_sender_credentials_tested=True,sequence_and_frame_scope_enforced=True,reentrant_relay_cleanup_denied=True,real_pidfd_relay_and_control_server_supervision_tested=True,both_guarded_native_endpoints_integrated=True,actual_node_driver_and_lease_bridge_integrated=True,split_requests_and_replies_tested=True,attached_rights_and_different_writer_denied=True,stalled_callbacks_retired=True,invalid_proof_and_post_mapping_revocation_denied=True,parent_challenge_and_channel_bound=True,original_signatures_and_signed_commit_ack_required=True,distinct_root_and_approval_keys_enforced=True,mandatory_measured_peer_currentness_port=True,release_ack_distinct_from_local_close=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_installed=False,full_identifier_obfuscation=False,live_commit_issuer_accepted=False,durable_adoption_accepted=False,authenticated_ipc_accepted=False,opaque_lease_bridge_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
