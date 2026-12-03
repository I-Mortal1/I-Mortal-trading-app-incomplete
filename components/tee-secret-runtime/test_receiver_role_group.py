"""Real pidfd retirement; synthetic guardian ports, no cgroup acceptance."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]

def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
    sources=['receiver_role_group.c','provider_group.c','provider_spawn.c']
    names=sources+['receiver_role_group.h','provider_group.h','provider_spawn.h','provider_watchdog.h','tests/test_receiver_role_group.c','test_receiver_role_group.py']
    snapshot=lambda:{n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    def run(args):
        result=subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=60)
        if result.returncode:raise RuntimeError('ROLE_GROUP_BUILD_FAILED:'+result.stderr[:1800])
        return result
    output=ROOT/'artifacts/receiver-role-lifecycle-20261102';output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='imortal-role-lifecycle-') as tmp:
        work=Path(tmp)
        for source in ['receiver_role_group.c','tests/test_receiver_role_group.c']:run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(Path(source).stem+'.analysis.o'))])
        runner=work/'runner';run(['cc',*flags,*sources,'tests/test_receiver_role_group.c','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(runner)])
        for iteration in range(2):
            for case in range(36):
                result=subprocess.run([str(runner),str(case)],env=env,capture_output=True,timeout=10)
                if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'ROLE_GROUP_CASE_FAILED:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1800])
        archives=[]
        for iteration in range(2):
            objects=[]
            for source in sources:
                obj=work/(source+'.o');run(['cc',*flags,'-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
            archive=work/(str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1];(output/'receiver-role-group.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='fixed-receiver-role-group-lifecycle-software-only',source_sha256=pins,scenarios_per_run=36,runs=2,total_native_checks=72,real_clone3_and_pidfd_retirement=True,any_role_exit_retires_peers=True,supervisor_descriptors_closed_before_child_entry=True,guardian_ports_mandatory=True,stop_attempt_not_blocked_by_currentness_revocation=True,uncertain_stop_ack_not_retried=True,descendant_empty_assertion_port_required=True,actual_cgroup_guardian_accepted=False,local_delegated_cgroup_available=False,cgroup_and_whole_service_retirement_accepted=False,production_launcher_linked=False,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (output/'native-review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':main()
