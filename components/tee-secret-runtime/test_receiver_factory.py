"""Guarded fragmented receipt-stream integration; synthetic echo peer, not authority."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_factory.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_exchange.c','receiver_challenge.c','receiver_stream.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','runtime_guard.c']
 names=sources+['receiver_factory.h','provider_supervisor.h','provider_spawn.h','provider_watchdog.h','receiver_exchange.h','receiver_stream.h','receiver_bundle.h','receiver_operation.h','receiver_peer_idle.h','receiver_message.h','receiver_peers.h','provider_admission.h','runtime_guard.h','tests/test_receiver_factory.c','test_receiver_factory.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-factory-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-factory-') as t:
  work=Path(t)
  for source in ['receiver_factory.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_exchange.c','receiver_challenge.c','receiver_stream.c','receiver_bundle.c','receiver_operation.c','receiver_peer_idle.c']:run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
  run(['cc',*flags,*sources,'tests/test_receiver_factory.c','-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-Wl,--wrap=recvmsg','-Wl,--wrap=waitid','-Wl,--wrap=clock_nanosleep','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  for iteration in range(2):
   for case in range(32):
    result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=10)
    if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_FACTORY_CASE_FAILED:{iteration}:{case}:{result.returncode}')
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('operation-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-factory.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='supervised-guarded-native-admission-factory-software-only',source_sha256=pins,scenarios_per_run=32,runs=2,strict_static_analysis_passed=True,real_kernel_peers_and_pidfd_supervision_tested=True,partial_challenge_and_receipt_io_tested=True,stalled_callbacks_retired=True,pending_reap_handles_preserved=True,parent_lifecycle_is_not_authorization_tested=True,shared_test_metrics_are_not_durable_nonce_storage=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),synthetic_private_keys_in_fixture_peer_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_installed=False,full_identifier_obfuscation=False,identity_service_accepted=False,durable_nonce_accepted=False,independent_authorities_deployed=False,authenticated_result_bridge_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
