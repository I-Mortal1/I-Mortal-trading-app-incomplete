"""Guarded result proof verification; synthetic in-memory signers, no live service."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_node_relay.c','receiver_control_client.c','receiver_control_client_codec.c','receiver_control.c','receiver_control_codec.c','receiver_export.c','receiver_challenge.c','receiver_stream.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_lease.c','receiver_result_ipc.c','receiver_result.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
 names=sources+['receiver_node_relay.h','receiver_control_client.h','receiver_control.h','receiver_export.h','receiver_exchange.h','receiver_stream.h','provider_supervisor.h','provider_spawn.h','provider_watchdog.h','receiver_lease.h','receiver_result_ipc.h','tests/test_receiver_result.c','receiver_result.h','receiver_bundle.h','receiver_operation.h','receiver_message.h','receiver_peers.h','receiver_peer_idle.h','provider_admission.h','registry_receipt.h','runtime_guard.h','tests/test_receiver_principal_binding.c','test_receiver_principal_binding.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-principal-binding-native-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-result-') as t:
  work=Path(t);run(['cc',*flags,'-fanalyzer','-c','receiver_node_relay.c','-o',str(work/'analysis.o')])
  helper=ROOT/'components/local-trading-agent/tests/native-principal-binding-peer.mjs'
  extra_names=['components/local-trading-agent/src/model-receiver-principal-binding.mjs','components/local-trading-agent/src/model-receiver-native-driver.mjs','components/local-trading-agent/src/model-receiver-lease-bridge.mjs','components/local-trading-agent/tests/native-principal-binding-peer.mjs'];extra_pins={n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in extra_names}
  candidate=ROOT/'artifacts/receiver-principal-binding-20261102/linux'
  closure=json.loads((candidate/'review.json').read_text())
  transformed=candidate/'component/components/local-trading-agent/src/model-receiver-principal-binding.mjs';transformed_pin=hashlib.sha256(transformed.read_bytes()).hexdigest()
  def check_closure():
   for name,item in closure['files'].items():
    raw=(candidate/'component'/name).read_bytes();assert len(raw)==item['size'] and hashlib.sha256(raw).hexdigest()==item['sha256']
   for name,pin in closure['sources'].items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==pin
  check_closure()
  for profile,entry in [('source','source'),('transformed',transformed.as_uri())]:
   run(['cc',*flags,'-DIMORTAL_NODE_TEST_PATH='+json.dumps(str(helper)),'-DIMORTAL_NATIVE_DRIVER_ENTRY='+json.dumps(entry),*sources,'tests/test_receiver_principal_binding.c','-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
   for iteration in range(2):
    for case in [0,3,4,5,7,8,9,12,13,14,15,25,26,27]:
     result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=20)
     if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'NODE_RELAY_CASE_FAILED:{profile}:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1600])
  check_closure()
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
 review=dict(scope='principal-binding-real-node-native-relay-software-only',source_sha256=pins,extra_source_sha256=extra_pins,scenarios_per_run=14,runs=2,runtime_profiles=2,total_native_runs=56,transformed_principal_binding_sha256=transformed_pin,dependency_closure_rechecked=True,actual_kernel_credentials_tested=True,actual_node_and_guarded_native_endpoints_integrated=True,synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,full_identifier_obfuscation=False,actual_identity_service_accepted=False,actual_credential_service_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
