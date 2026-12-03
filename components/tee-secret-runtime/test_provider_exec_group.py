"""Nonroot Linux software integration: sealed ELF replacement under group supervision."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
    names=['provider_exec_group.c','provider_exec_group.h','provider_exec.c','provider_exec.h','provider_group.c','provider_group.h','provider_spawn.c','provider_spawn.h','provider_watchdog.h','runtime_guard.c','runtime_guard.h','tests/test_provider_exec_group.c','tests/provider_exec_group_fixture.c','test_provider_exec_group.py']
    def snapshot():return {n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C','IMORTAL_UNTRUSTED_ENVIRONMENT':'must-not-survive'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    def run(args):return subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=30,check=True)
    with tempfile.TemporaryDirectory(prefix='imortal-exec-group-') as directory:
        work=Path(directory)
        for label,definition in [('normal',[]),('failure',['-DFAIL_ROLE=2']),('stall-registry',['-DSTALL_ROLE=1']),('stall-admission',['-DSTALL_ROLE=3'])]:
            run(['cc',*flags,'-static',*definition,'tests/provider_exec_group_fixture.c','-o',str(work/label)])
        for source in ['provider_exec_group.c','provider_exec.c','tests/test_provider_exec_group.c']:
            run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(Path(source).stem+'.analysis.o'))])
        sources=['provider_exec_group.c','provider_exec.c','provider_group.c','provider_spawn.c','runtime_guard.c']
        run(['cc',*flags,*sources,'tests/test_provider_exec_group.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
        for iteration in range(2):
            for case in range(20):
                label={9:'failure',10:'stall-registry',11:'stall-admission'}.get(case,'normal')
                result=subprocess.run([str(work/'runner'),str(work/label),str(case)],env=env,capture_output=True,timeout=10)
                if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'EXEC_GROUP_CASE_FAILED:{iteration}:{case}:{result.returncode}')
        archives=[]
        for iteration in range(2):
            objects=[]
            for source in sources:
                obj=work/(Path(source).stem+'.o');run(['cc',*flags,'-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
            archive=work/f'group-{iteration}.a';run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
        if archives[0]!=archives[1] or pins!=snapshot():raise RuntimeError('SOURCE_OR_ARCHIVE_CHANGED')
        archive_hash=hashlib.sha256(archives[0]).hexdigest()
    print(json.dumps(dict(scope='supervised-sealed-executable-group-software-only',source_sha256=pins,scenarios_per_run=20,runs=2,strict_static_analysis_passed=True,two_archive_builds_identical=True,archive_sha256=archive_hash,archive_retained=False,actual_process_replacement_tested=True,production_host_installed=False,authority_wiring_complete=False,clean_exit_is_authorization=False,production_ready=False,live_signing_enabled=False,full_identifier_obfuscation=False,platform_scope='Linux x86_64 backend only; Windows/Linux/Android/iOS/macOS clients unchanged; no hardware or Apple acceptance')))
if __name__=='__main__':main()
