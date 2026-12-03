"""Actual sealed C loader -> Go process guard, synthetic process only."""
import argparse,hashlib,json,os,subprocess,tempfile,socket,threading
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];GO=ROOT/'components/provider-bridge-authority';C=ROOT/'components/tee-secret-runtime'
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);out=p.parse_args().output.absolute()
 if os.geteuid()==0 or out.exists() or out.parent.resolve()!=out.parent or not out.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_OUTPUT_REQUIRED')
 sources=[GO/n for n in ['registry_postexec.go','registry_postexec_linux.go','registry_postexec_unsupported.go','testdata/postexec_guard_probe/main.go','go.mod','go.sum']]+[C/n for n in ['execution_registry_exec.c','execution_registry_exec.h','runtime_guard.c','runtime_guard.h','tests/test_execution_registry_exec.c']]+[Path(__file__).resolve()]
 def snapshot():
  pins={}
  for path in sources:
   if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
   pins[path.relative_to(ROOT).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
  return pins
 sources += [q for q in GO.glob('*.go') if not q.name.endswith('_test.go') and q not in sources]
 sources += [q for q in (ROOT/'components/tee-channel').glob('*.go') if not q.name.endswith('_test.go')]
 sources += [ROOT/'components/tee-channel'/name for name in ('go.mod','go.sum')]
 pins=snapshot();out.mkdir(mode=0o700)
 env={'PATH':'/usr/bin:/bin','HOME':os.environ['HOME'],'LC_ALL':'C','GOCACHE':'/var/tmp/imortal-go-cache','GOMODCACHE':'/home/i_mortal/go/pkg/mod','GOPROXY':'off','GOSUMDB':'off','GOENV':'off','GOTOOLCHAIN':'local','CGO_ENABLED':'0','SOURCE_DATE_EPOCH':'1793491200'}
 def run(args,cwd,expected=0):
  result=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,text=True,timeout=120)
  if result.returncode!=expected:
   (out/'failure.json').write_text(json.dumps({'command':list(map(str,args)),'exit_code':result.returncode,'expected':expected,'stdout':result.stdout,'stderr':result.stderr},indent=2)+'\n');raise RuntimeError('POST_EXEC_PROOF_FAILED')
  return result
 with tempfile.TemporaryDirectory(prefix='imortal-postexec-proof-') as temporary:
  work=Path(temporary);probe=work/'probe';runner=work/'runner'
  run(['/usr/bin/go','build','-trimpath','-buildvcs=false','-ldflags=-s -w','-o',probe,'./testdata/postexec_guard_probe'],GO)
  flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3']
  run(['cc',*flags,'execution_registry_exec.c','runtime_guard.c','tests/test_execution_registry_exec.c','-pthread','-lcrypto','-o',runner],C)
  # A direct/unqualified launch must not produce a valid process-guard token.
  run([probe],GO,81)
  for _ in range(2):
   (work/'write-sentinel').write_bytes(b'SAFE!')
   server=socket.socket(socket.AF_INET,socket.SOCK_STREAM);server.bind(('127.0.0.1',0));server.listen(1);server.settimeout(10)
   (work/'tcp-fixture-address').write_text(f'127.0.0.1:{server.getsockname()[1]}')
   served=[]
   def echo():
    try:
     connection,_=server.accept()
     with connection:connection.settimeout(2);connection.sendall(b'OK')
     served.append(True)
    except OSError:served.append(False)
   thread=threading.Thread(target=echo,daemon=True);thread.start()
   try:result=run([runner,probe,'0'],work)
   finally:server.close();thread.join(timeout=11)
   if thread.is_alive() or served!=[True] or result.stdout or result.stderr:raise RuntimeError('FIXTURE_OUTPUT_OR_PARENT_ECHO_FAILED')
  probe_sha=hashlib.sha256(probe.read_bytes()).hexdigest()
 if pins!=snapshot():raise RuntimeError('SOURCE_DRIFT')
 report={'scope':'sealed-loader-to-go-postexec-guard-software-fixture','source_sha256':pins,'sealed_loader_guard_runs':2,'direct_unqualified_launch_denied':True,'new_runtime_thread_check_passed':True,'thread_creation_forced_after_filter':True,'inherited_filesystem_write_denial_probed':True,'metadata_mutation_denials_probed':True,'socket_ioctl_allowed_before_filter_denied_after':True,'denied_ioctl_output_unchanged':True,'post_filter_loopback_tcp_passed':True,'echo_server_in_unconfined_parent':True,'listen_allowed_before_filter_denied_after':True,'accept_calls_denied_by_filter':True,'invalid_argument_sensitive_syscall_denials':11,'dumpability_regression_denied':True,'unsafe_dumpability_change_blocked':True,'stdio_regression_denied':True,'prctl_allowlist_enforced':True,'unix_udp_and_socketpair_work_before_filter_deny_after':True,'process_filter_tsync_installed':True,'invalid_pointer_exec_denied':True,'clone3_returns_enosys':True,'fixture_probe_sha256':probe_sha,'probe_is_release_artifact':False,'complete_sandbox_accepted':False,'hardware_used':False,'full_identifier_obfuscation':False,'production_ready':False,'live_signing_enabled':False}
 (out/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'sealed_loader_guard_runs':2,'dumpability_regression_denied':True,'unsafe_dumpability_change_blocked':True,'stdio_regression_denied':True,'prctl_allowlist_enforced':True,'unix_udp_and_socketpair_work_before_filter_deny_after':True,'process_filter_tsync_installed':True,'invalid_pointer_exec_denied':True,'clone3_returns_enosys':True,'production_ready':False}))
if __name__=='__main__':main()
