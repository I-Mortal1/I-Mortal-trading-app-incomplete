"""Build/test supervised admission-child factory candidate; no production installation."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);output=p.parse_args().output.absolute()
if os.geteuid()==0 or output.exists() or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_ARTIFACT_REQUIRED')
core=['provider_factory','provider_request','provider_group','provider_supervisor','provider_spawn','provider_watchdog','provider_operation','provider_receive','provider_binding','provider_channels','provider_admission','runtime_guard']
names=[stem+suffix for stem in core for suffix in ['.c','.h']]+['tests/test_provider_factory.c','tests/test_provider_group.c','tests/test_provider_supervisor.c','tests/test_provider_spawn_boundaries.c','tests/test_provider_spawn.c','tests/test_provider_watchdog.c','tests/test_provider_operation.c','tests/provider_sign_fixture.h','tests/test_provider_receive.c','tests/test_provider_binding.c','tests/test_provider_channels.c','tests/test_provider_admission.c','build_provider_factory_candidate.py']
def snapshot():
    pins={}
    for name in names:
        path=BASE/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[path.relative_to(ROOT).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-provider-factory-') as temporary:
    work=Path(temporary);env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/src']
    def run(command):
        result=subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60)
        if result.returncode:
            (output/'failure.json').write_text(json.dumps(dict(command=command,exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr),indent=2)+'\n')
            result.check_returncode()
        return result
    for name in ['provider_factory.c','provider_request.c','provider_channels.c','provider_supervisor.c','provider_group.c','tests/test_provider_group.c','tests/test_provider_factory.c','tests/test_provider_supervisor.c']:run(['/usr/bin/cc',*flags,'-fanalyzer','-c',name,'-o',str(work/(Path(name).stem+'.analysis.o'))])
    suites={
        'factory':([stem+'.c' for stem in core]+['tests/test_provider_factory.c'],43),
        'group':(['provider_group.c','provider_spawn.c','runtime_guard.c','tests/test_provider_group.c'],22),
        'supervisor':(['provider_supervisor.c','provider_spawn.c','provider_watchdog.c','runtime_guard.c','tests/test_provider_supervisor.c'],15),
        'boundaries':(['provider_spawn.c','provider_watchdog.c','runtime_guard.c','tests/test_provider_spawn_boundaries.c'],5),
        'spawn':(['provider_spawn.c','provider_watchdog.c','runtime_guard.c','tests/test_provider_spawn.c'],10),
        'watchdog':(['provider_watchdog.c','runtime_guard.c','tests/test_provider_watchdog.c'],14),
        'operation':([stem+'.c' for stem in core]+['tests/test_provider_operation.c'],26),
        'receive':(['provider_receive.c','provider_binding.c','provider_channels.c','runtime_guard.c','tests/test_provider_receive.c'],20),
        'binding':(['provider_binding.c','provider_channels.c','tests/test_provider_binding.c'],16),
        'channels':(['provider_channels.c','tests/test_provider_channels.c'],17),
        'admission':(['provider_admission.c','runtime_guard.c','tests/test_provider_admission.c'],35),
    }
    logs=[]
    for label,(sources,count) in suites.items():
        test=work/label;extra=['-Wl,--wrap=clock_gettime','-Wl,--wrap=send'] if label=='factory' else ['-Wl,--wrap=fcntl','-Wl,--wrap=waitid','-Wl,--wrap=write','-Wl,--wrap=timerfd_settime'] if label=='group' else ['-Wl,--wrap=fcntl','-Wl,--wrap=waitid'] if label=='supervisor' else ['-Wl,--wrap=clock_gettime'] if label=='operation' else ['-pthread','-Wl,--wrap=readdir'] if label=='spawn' else ['-Wl,--wrap=fcntl'] if label=='boundaries' else [];run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',*extra,*sources,'-lcrypto','-o',str(test)])
        for _ in range(2):
            observed=run([str(test)]).stdout
            summary={'binding':'16 kernel channel binding/request scenarios passed; metadata is not authorization\n','admission':'35 scenarios passed: guard, valid/replay, 29 rejection cases, three mandatory ports\n'}
            if label in summary:
                if observed!=summary[label]:raise ValueError('SCENARIO_SUMMARY_MISMATCH:'+label)
            elif len(observed.splitlines())!=count or len(set(observed.splitlines()))!=count:raise ValueError('SCENARIO_OUTPUT_COUNT_MISMATCH:'+label)
            logs.append(label+': '+observed)
    archives=[]
    for i in range(2):
        objects=[]
        for stem in core:
            obj=work/(stem+'.o');run(['/usr/bin/cc',*flags,'-c',stem+'.c','-o',str(obj)]);run(['/usr/bin/strip','--strip-debug',str(obj)]);objects.append(str(obj))
        archive=work/('operation-'+str(i)+'.a');run(['/usr/bin/ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
    if archives[0]!=archives[1] or snapshot()!=pins:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
    symbols=run(['/usr/bin/nm','-u',str(archive)]).stdout
    if any(name in symbols for name in ['DigestSign','keygen','PrivateKey','system','execve','popen']):raise ValueError('FORBIDDEN_OPERATION_API')
    (output/'provider-factory.a').write_bytes(archives[0]);(output/'tests.txt').write_text(''.join(logs));(output/'undefined-symbols.txt').write_text(symbols)
    report=dict(scope='supervised-admission-child-factory-software-candidate-not-production-signing',source_sha256=pins,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_objects=core,static_analysis_passed=True,two_builds_identical=True,scenarios_per_run={label:count for label,(_,count) in suites.items()},runs=2,openssl=run(['/usr/bin/openssl','version']).stdout.strip(),compiler=run(['/usr/bin/cc','--version']).stdout.splitlines()[0],two_real_sender_processes_in_integrated_tests=True,test_signing_excluded_from_archive=True,local_one_shot_latch=True,local_monotonic_elapsed_limit_seconds=15,atomic_clone3_pidfd_spawn_implemented=True,atomic_spawn_installed_in_factory=False,admission_child_fixed_fd_inventory_tested=True,admission_child_factory_entrypoint_implemented=True,public_request_exchange_implemented=True,request_wire_bytes=188,authority_server_enrollment_implemented=False,supervised_factory_software_tested=True,signing_worker_fd_policy_unchanged=True,child_fd_inventory_accepted=False,pidfd_watchdog_implemented=True,watchdog_installed_in_factory=False,watchdog_tests_guarded_worker_stall=True,immediate_retirement_guaranteed=False,clean_exit_is_authorization=False,durable_nonce_service_accepted=False,independent_services_accepted=False,worker_extra_descriptor_admission_changed=False,production_factory_installed=False,hardware_attestation_verified=False,production_ready=False,live_signing_enabled=False,full_identifier_obfuscation=False,platform_scope='Linux x86_64 standalone backend software; all clients unchanged; no Apple/physical-device acceptance')
    report.update(supervisor_lifecycle_composition_implemented=True,supervisor_integrated_factory_scenarios=0,supervisor_lifecycle_scenarios=15,parent_preparation_before_child_release_tested=True,pending_retirement_ownership_tested=True,scenario_output_counts_verified=True,supervisor_composition_installed_in_production=False,parent_preparation_requires_external_host_containment=True)
    report.update(three_role_group_supervision_implemented=True,group_lifecycle_scenarios=22,factory_three_role_integration_scenarios=43,all_roles_timer_armed_before_first_release=True,known_sibling_supervision_handles_closed_in_children=True,production_group_host_installed=False)
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
