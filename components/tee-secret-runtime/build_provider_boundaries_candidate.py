"""Verify child cleanup and descriptor boundaries; never installs a factory."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);output=p.parse_args().output.absolute()
if os.geteuid()==0 or output.exists() or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_ARTIFACT_REQUIRED')
core=['provider_spawn','provider_watchdog','provider_operation','provider_receive','provider_binding','provider_channels','provider_admission','runtime_guard']
names=[stem+suffix for stem in core for suffix in ['.c','.h']]+['tests/test_provider_spawn_boundaries.c','tests/test_provider_spawn.c','tests/test_provider_watchdog.c','tests/test_provider_operation.c','tests/provider_sign_fixture.h','tests/test_provider_receive.c','tests/test_provider_binding.c','tests/test_provider_channels.c','tests/test_provider_admission.c','build_provider_boundaries_candidate.py']
def snapshot():
    pins={}
    for name in names:
        path=BASE/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[path.relative_to(ROOT).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
prior_path=ROOT/'artifacts/provider-spawn-20261031/candidate-reviewed/verification.json';prior_bytes=prior_path.read_bytes();prior=json.loads(prior_bytes)
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-provider-boundaries-') as temporary:
    work=Path(temporary);env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/src']
    def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
    for name in ['tests/test_provider_spawn_boundaries.c']:run(['/usr/bin/cc',*flags,'-fanalyzer','-c',name,'-o',str(work/(Path(name).stem+'.analysis.o'))])
    suites={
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
        test=work/label;extra=['-Wl,--wrap=clock_gettime'] if label=='operation' else ['-pthread','-Wl,--wrap=readdir'] if label=='spawn' else ['-Wl,--wrap=fcntl'] if label=='boundaries' else [];run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',*extra,*sources,'-lcrypto','-o',str(test)])
        for _ in range(2):logs.append(label+': '+run([str(test)]).stdout)
    archives=[]
    for i in range(2):
        objects=[]
        for stem in core:
            obj=work/(stem+'.o');run(['/usr/bin/cc',*flags,'-c',stem+'.c','-o',str(obj)]);run(['/usr/bin/strip','--strip-debug',str(obj)]);objects.append(str(obj))
        archive=work/('operation-'+str(i)+'.a');run(['/usr/bin/ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
    if archives[0]!=archives[1] or snapshot()!=pins or prior_path.read_bytes()!=prior_bytes or hashlib.sha256(archives[0]).hexdigest()!=prior['archive_sha256']:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
    symbols=run(['/usr/bin/nm','-u',str(archive)]).stdout
    if any(name in symbols for name in ['DigestSign','keygen','PrivateKey','system','execve','popen']):raise ValueError('FORBIDDEN_OPERATION_API')
    (output/'provider-boundaries.a').write_bytes(archives[0]);(output/'tests.txt').write_text(''.join(logs));(output/'undefined-symbols.txt').write_text(symbols)
    report=dict(scope='child-retirement-and-undeclared-descriptor-rejection-software-verification',source_sha256=pins,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_objects=core,static_analysis_passed=True,two_builds_identical=True,scenarios_per_run={label:count for label,(_,count) in suites.items()},runs=2,openssl=run(['/usr/bin/openssl','version']).stdout.strip(),compiler=run(['/usr/bin/cc','--version']).stdout.splitlines()[0],two_real_sender_processes_in_integrated_tests=True,test_signing_excluded_from_archive=True,local_one_shot_latch=True,local_monotonic_elapsed_limit_seconds=15,parent_death_tested=True,post_clone_denial_ownership_tested=True,undeclared_handle_rejection_tested=True,production_source_changed=False,atomic_clone3_pidfd_spawn_implemented=True,atomic_spawn_installed_in_factory=False,child_fd_inventory_accepted=False,pidfd_watchdog_implemented=True,watchdog_installed_in_factory=False,watchdog_tests_guarded_worker_stall=True,immediate_retirement_guaranteed=False,clean_exit_is_authorization=False,durable_nonce_service_accepted=False,independent_services_accepted=False,worker_extra_descriptor_admission_changed=False,production_factory_installed=False,hardware_attestation_verified=False,production_ready=False,live_signing_enabled=False,full_identifier_obfuscation=False,platform_scope='Linux x86_64 standalone backend software; all clients unchanged; no Apple/physical-device acceptance')
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
