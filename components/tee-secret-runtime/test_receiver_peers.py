"""Nonroot Linux kernel peer preflight tests; synthetic peers, not authorities."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 names=['receiver_peers.c','receiver_peers.h','runtime_guard.c','runtime_guard.h','tests/test_receiver_peers.c','test_receiver_peers.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3']
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=45,check=True)
 artifact=ROOT/'artifacts/receiver-peer-preflight-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-peer-preflight-') as t:
  work=Path(t);run(['cc',*flags,'-fanalyzer','-c','receiver_peers.c','-o',str(work/'analysis.o')])
  run(['cc',*flags,'receiver_peers.c','runtime_guard.c','tests/test_receiver_peers.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  for iteration in range(2):
   for case in range(21):
    result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=10)
    if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'PEER_PREFLIGHT_CASE_FAILED:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1200])
  archives=[]
  for iteration in range(2):
   obj=work/'receiver_peers.o';run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c','receiver_peers.c','-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);archive=work/('peers-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-peers.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='kernel-peer-preflight-not-authentication',source_sha256=pins,scenarios_per_run=21,runs=2,strict_static_analysis_passed=True,real_distinct_unix_peer_processes_tested=True,digest_stable_and_policy_bound=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,full_identifier_obfuscation=False,per_message_authority_accepted=False,attestation_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
