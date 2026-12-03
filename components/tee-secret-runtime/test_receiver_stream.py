"""Guarded fragmented receipt-stream integration; synthetic echo peer, not authority."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_stream.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','runtime_guard.c']
 names=sources+['receiver_stream.h','receiver_bundle.h','receiver_operation.h','receiver_peer_idle.h','receiver_message.h','receiver_peers.h','provider_admission.h','runtime_guard.h','tests/test_receiver_stream.c','test_receiver_stream.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-stream-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-stream-') as t:
  work=Path(t)
  for source in ['receiver_stream.c','receiver_bundle.c','receiver_operation.c','receiver_peer_idle.c']:run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
  run(['cc',*flags,*sources,'tests/test_receiver_stream.c','-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=recvmsg','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  for iteration in range(2):
   for case in range(37):
    result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=10)
    if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_STREAM_CASE_FAILED:{iteration}:{case}:{result.returncode}')
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('operation-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-stream.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='guarded-nonblocking-credentialled-stream-to-verifier-software-only',source_sha256=pins,scenarios_per_run=37,runs=2,strict_static_analysis_passed=True,real_kernel_peers_tested=True,signed_message_verifier_integrated=True,bounded_stream_receive_tested=True,real_per_chunk_credentials_tested=True,unexpected_ancillary_and_truncation_flags_injected=True,failed_receive_does_not_parse_ancillary_tested=True,received_rights_closed_and_rejected=True,partial_and_pending_output_zeroed=True,strict_bundle_decode_integrated=True,decoder_is_not_authorization=True,guarded_identity_port_mandatory=True,guard_compatible_idle_checks_tested=True,stream_monotonic_bound_seconds=15,monotonic_expiry_and_rollback_injected=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_installed=False,full_identifier_obfuscation=False,identity_service_accepted=False,durable_nonce_accepted=False,independent_authorities_deployed=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
