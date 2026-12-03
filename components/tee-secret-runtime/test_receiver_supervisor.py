"""Offline nonroot supervised sealed receiver tests; no authority deployment."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['receiver_supervisor.c','receiver_watchdog.c','receiver_exec.c','provider_spawn.c','runtime_guard.c']
 names=sources+['receiver_supervisor.h','receiver_watchdog.h','receiver_exec.h','provider_spawn.h','provider_watchdog.h','runtime_guard.h','tests/test_receiver_supervisor.c','tests/test_receiver_watchdog.c','test_receiver_supervisor.py']
 pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3']
 def run(args):return subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,check=True,timeout=60)
 artifact=ROOT/'artifacts/receiver-supervision-20261102';artifact.mkdir(exist_ok=True)
 image=ROOT/'artifacts/channel-runtime-image-20261102/image-a';build=json.loads((image/'build-review.json').read_text());assert hashlib.sha256((image/'receiver-runtime.squashfs').read_bytes()).hexdigest()==build['image_sha256']
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-supervisor-') as temporary:
  work=Path(temporary)
  for source in ['receiver_supervisor.c','receiver_watchdog.c','receiver_exec.c']:
   run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
  run(['cc',*flags,*sources,'tests/test_receiver_supervisor.c','-lcrypto','-Wl,--wrap=waitid','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  run(['cc',*flags,'receiver_watchdog.c','runtime_guard.c','tests/test_receiver_watchdog.c','-o',str(work/'watchdog')])
  watchdog_logs=[]
  for iteration in range(2):
   result=run([str(work/'watchdog')]);assert result.stdout.count('-passed')==14;watchdog_logs.append(result.stdout)
  (artifact/'watchdog-tests.log').write_text(''.join(watchdog_logs))
  extracted=work/'image';run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(image/'receiver-runtime.squashfs')])
  base=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--new-session','--clearenv','--ro-bind',str(extracted),'/',
   '--ro-bind',str(work),'/test','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state','--chdir','/state','/test/runner','/usr/bin/node']
  for iteration in range(2):
   for case in range(19):
    result=subprocess.run([*base,str(case)],env=env,capture_output=True,timeout=10)
    if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_SUPERVISION_CASE_FAILED:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1500])
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('supervisor-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-supervision.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='native-supervised-sealed-node-lifecycle-software-only',source_sha256=pins,scenarios_per_run=19,runs=2,strict_static_analysis_passed=True,actual_sealed_node_exec_tested=True,pending_reap_ownership_tested=True,watchdog_scenarios_per_run=14,watchdog_runs=2,maximum_deadline_ms=60000,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),image_sha256=build['image_sha256'],archive_installed=False,full_identifier_obfuscation=False,native_peer_authentication_accepted=False,os_containment_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
