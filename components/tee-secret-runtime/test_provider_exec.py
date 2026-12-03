"""Linux nonroot loader software acceptance; synthetic executables, no authorities."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
    sources=['provider_exec.c','provider_exec.h','runtime_guard.c','runtime_guard.h','tests/test_provider_exec.c','tests/provider_exec_fixture.c','test_provider_exec.py']
    pins={name:hashlib.sha256((BASE/name).read_bytes()).hexdigest() for name in sources}
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','IMORTAL_UNTRUSTED_ENVIRONMENT':'must-not-survive'}
    flags=['-I.','-std=c11','-O2','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3']
    def run(args):return subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=30,check=True)
    with tempfile.TemporaryDirectory(prefix='imortal-executable-pin-') as temporary:
        work=Path(temporary)
        run(['cc',*flags,'-static','tests/provider_exec_fixture.c','-o',str(work/'fixture')])
        run(['cc',*flags,'-fanalyzer','-c','provider_exec.c','-o',str(work/'analysis.o')])
        run(['cc',*flags,'provider_exec.c','runtime_guard.c','tests/test_provider_exec.c','-lcrypto','-o',str(work/'runner')])
        for iteration in range(2):
            for case in range(21):
                result=subprocess.run([str(work/'runner'),str(work/'fixture'),str(case)],env=env,capture_output=True,timeout=10)
                expected=0 if case<3 or case==17 else 77
                if result.returncode!=expected or result.stdout or result.stderr:raise RuntimeError(f'LOADER_CASE_FAILED:{iteration}:{case}:{result.returncode}')
    if pins!={name:hashlib.sha256((BASE/name).read_bytes()).hexdigest() for name in sources}:raise RuntimeError('SOURCE_CHANGED')
    print(json.dumps(dict(scope='sealed-executable-loader-software-only',source_sha256=pins,scenarios_per_run=21,runs=2,static_analysis_passed=True,production_host_installed=False,authority_wiring_complete=False,production_ready=False,live_signing_enabled=False,platform_scope='Linux backend; five client platforms unchanged; hardware and Apple acceptance not established')))
if __name__=='__main__':main()
