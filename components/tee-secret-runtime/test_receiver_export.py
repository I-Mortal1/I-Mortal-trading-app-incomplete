"""Guarded result proof verification; synthetic in-memory signers, no live service."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_result_ipc.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_export.c','receiver_challenge.c','receiver_stream.c','receiver_result.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
 names=sources+['receiver_export.h','provider_supervisor.h','provider_spawn.h','provider_watchdog.h','tests/test_receiver_export_supervised.c','receiver_stream.h','receiver_exchange.h','tests/test_receiver_export_factory.c','receiver_result_ipc.h','tests/test_receiver_result.c','receiver_result.h','receiver_bundle.h','receiver_operation.h','receiver_message.h','receiver_peers.h','receiver_peer_idle.h','provider_admission.h','registry_receipt.h','runtime_guard.h','tests/test_receiver_export.c','test_receiver_export.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-export-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-result-') as t:
  work=Path(t);run(['cc',*flags,'-fanalyzer','-c','receiver_export.c','-o',str(work/'analysis.o')])
  for fixture,count in [('test_receiver_export.c',36),('test_receiver_export_factory.c',40),('test_receiver_export_supervised.c',47)]:
   run(['cc',*flags,*sources,'tests/'+fixture,'-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-Wl,--wrap=recvmsg','-Wl,--wrap=clock_nanosleep','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
   for iteration in range(2):
    for case in range(count):
     result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=10)
     if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_EXPORT_CASE_FAILED:{fixture}:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1200])
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('result-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-export.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='guarded-signed-result-export-software-only',source_sha256=pins,scenarios_per_run=123,supervised_scenarios=47,direct_export_scenarios=36,challenge_to_export_scenarios=40,runs=2,strict_static_analysis_passed=True,actual_kernel_sender_credentials_tested=True,three_signature_parent_reverification_tested=True,commit_uncertainty_not_refunded=True,parent_challenge_and_channel_bound=True,original_signatures_and_signed_commit_ack_required=True,distinct_root_and_approval_keys_enforced=True,parent_adoption_positive_fixture_passed=True,post_consumption_and_commit_failures_not_refunded_tested=True,supervisor_required=True,actual_factory_pidfd_composition_tested=True,supervised_factory_to_native_ipc_verifier_tested=True,blocked_identity_nonce_and_commit_callbacks_retired=True,clean_exit_without_packet_not_authority_tested=True,root_admission_before_consumption_tested=True,root_revocation_after_commit_tested=True,post_send_revocation_denied_by_parent_tested=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_installed=False,full_identifier_obfuscation=False,live_commit_issuer_accepted=False,durable_adoption_accepted=False,authenticated_ipc_accepted=False,opaque_lease_bridge_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
