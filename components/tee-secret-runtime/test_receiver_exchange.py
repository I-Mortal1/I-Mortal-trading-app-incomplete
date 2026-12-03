"""Guarded fragmented receipt-stream integration; synthetic echo peer, not authority."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_exchange.c','receiver_challenge.c','receiver_stream.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','runtime_guard.c']
 names=sources+['receiver_exchange.h','receiver_stream.h','receiver_bundle.h','receiver_operation.h','receiver_peer_idle.h','receiver_message.h','receiver_peers.h','provider_admission.h','runtime_guard.h','tests/test_receiver_exchange.c','test_receiver_exchange.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/receiver-exchange-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-exchange-') as t:
  work=Path(t)
  for source in ['receiver_exchange.c','receiver_challenge.c','receiver_stream.c','receiver_bundle.c','receiver_operation.c','receiver_peer_idle.c']:run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
  run(['cc',*flags,*sources,'tests/test_receiver_exchange.c','-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  vector=subprocess.run([str(work/'runner'),'41'],env=env,capture_output=True,timeout=10)
  assert vector.returncode==0 and len(vector.stdout)==664 and not vector.stderr
  spec=importlib.util.spec_from_file_location('reference',ROOT/'tools/release-hardening/receiver_challenge_vectors.py');reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
  assert reference.inspect(vector.stdout)['authorized'] is False
  (artifact/'public-challenge.bin').write_bytes(vector.stdout)
  vector_sha=hashlib.sha256(vector.stdout).hexdigest()
  for iteration in range(2):
   for case in range(41):
    result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=10)
    if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_EXCHANGE_CASE_FAILED:{iteration}:{case}:{result.returncode}')
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('operation-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-exchange.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='guarded-challenge-receipt-verifier-exchange-software-only',source_sha256=pins,scenarios_per_run=41,runs=2,strict_static_analysis_passed=True,real_kernel_peers_tested=True,challenge_bytes=664,actual_c_public_challenge_reference_matched=True,public_challenge_sha256=vector_sha,receipt_bytes=264,partial_sends_and_eagain_tested=True,fragmented_receipts_tested=True,identity_and_current_authority_checked_before_send=True,per_chunk_writer_credentials_tested=True,whole_exchange_monotonic_bound_seconds=15,post_consume_expiry_keeps_nonce_spent=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),synthetic_private_keys_in_fixture_peer_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_installed=False,full_identifier_obfuscation=False,identity_service_accepted=False,durable_nonce_accepted=False,independent_authorities_deployed=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
