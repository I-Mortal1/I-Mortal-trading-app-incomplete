"""Offline nonroot native sealed receiver loader tests, not production authority."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 spec=importlib.util.spec_from_file_location('policy',ROOT/'tools/release-hardening/receiver_node_policy.py');policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(policy)
 expected=['imortal-model-receiver',*policy.OPTIONS,'--allow-fs-read=/proc/self/fd/4','--preserve-symlinks-main','--experimental-default-type=module','/proc/self/fd/4']
 names=['receiver_exec.c','receiver_exec.h','runtime_guard.c','runtime_guard.h','tests/test_receiver_exec.c','test_receiver_exec.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 artifact=ROOT/'artifacts/receiver-native-loader-20261102';artifact.mkdir(exist_ok=True)
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3']
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C','IMORTAL_UNTRUSTED_ENVIRONMENT':'must-not-survive'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=45,check=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-loader-') as t:
  work=Path(t);fixture=work/'fixture.c'
  fixture.write_text('#include <string.h>\n#include <fcntl.h>\n#include <unistd.h>\nextern char **environ;\nint main(int argc,char **argv){const char *expected[]={'+','.join(json.dumps(s) for s in expected)+'};if(argc!=(int)(sizeof(expected)/sizeof(*expected))||environ[0])return 91;for(int i=0;i<argc;i++)if(strcmp(argv[i],expected[i]))return 92;if(fcntl(3,F_GETFD)>=0||fcntl(4,F_GETFD)<0||fcntl(5,F_GETFD)<0||fcntl(6,F_GETFD)<0)return 93;for(int i=7;i<128;i++)if(fcntl(i,F_GETFD)>=0)return 94;return 0;}')
  run(['cc',*flags,'-static',str(fixture),'-o',str(work/'fixture')])
  run(['cc',*flags,'-fanalyzer','-c','receiver_exec.c','-o',str(work/'analysis.o')])
  run(['cc',*flags,'receiver_exec.c','runtime_guard.c','tests/test_receiver_exec.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
  for iteration in range(2):
   for case in range(21):
    result=subprocess.run([str(work/'runner'),str(work/'fixture'),str(case)],capture_output=True,timeout=10,env=env)
    expected_status=0 if case==0 else 77
    if result.returncode!=expected_status or result.stdout or result.stderr:raise RuntimeError(f'RECEIVER_LOADER_CASE_FAILED:{iteration}:{case}:{result.returncode}')
  image=ROOT/'artifacts/channel-runtime-image-20261102/image-a/receiver-runtime.squashfs';extracted=work/'image'
  run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(image)])
  result=subprocess.run(['/usr/bin/bwrap','--unshare-all','--die-with-parent','--new-session','--clearenv','--ro-bind',str(extracted),'/',
   '--ro-bind',str(work),'/test','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state','--chdir','/state',
   '/test/runner','/usr/bin/node','0'],capture_output=True,timeout=30,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
  if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'ACTUAL_SEALED_NODE_EXEC_FAILED:{result.returncode}')
  # Retain a separately reviewed stripped archive, never an installed launcher.
  archives=[]
  for index in range(2):
   obj=work/'receiver_exec.o';run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c','receiver_exec.c','-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);out=work/('receiver-'+str(index)+'.a');run(['ar','rcsD',str(out),str(obj)]);archives.append(out.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-exec.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='sealed-fixed-node-exec-linux-software-only',source_sha256=pins,policy_sha256=hashlib.sha256((ROOT/'tools/release-hardening/receiver_node_policy.py').read_bytes()).hexdigest(),scenarios_per_run=21,runs=2,strict_static_analysis_passed=True,actual_sealed_node_exec_in_image_passed=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_reproducible=True,archive_installed=False,native_peer_authentication_accepted=False,supervisor_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
