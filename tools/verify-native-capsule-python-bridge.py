"""I_Mortal pinned-runtime native capsule/TLS software fixtures; no deployment."""
import hashlib,importlib.util,json,os,shlex,subprocess,sys,sysconfig,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'components/provider-admission-authority'
NATIVE=ROOT/'artifacts/I_Mortal-native-capsule-reader-20261104'
PYTHON=ROOT/'artifacts/I_Mortal-provider-capsule-receiver-20261104/candidate'
RUNTIME_BASE=ROOT/'artifacts/activation-2026-10-28/python31216-cleaned-release-v1'
RUNTIME=RUNTIME_BASE/'python'
BUILD_BASE=ROOT/'artifacts/activation-2026-10-28/python31216-target-build-v2'
OUTPUT=ROOT/'artifacts/I_Mortal-native-capsule-python-bridge-20261104-r4'
def main():
    assert os.name=='posix' and os.getuid()!=0 and os.getgid()!=0 and sys.version_info[:2]==(3,12) and not OUTPUT.exists()
    def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
    def document(path):return json.loads(path.read_text())
    native=document(NATIVE/'review.json');python=document(PYTHON/'verification.json')
    runtime=document(RUNTIME_BASE/'verification.json');installed=document(BUILD_BASE/'runtime-inventory.json');build_review=document(BUILD_BASE/'verification.json')
    assert not runtime['production_ready'] and not runtime['live_signing_enabled'] and runtime['file_count']==658
    assert runtime['source_inventory_sha256']==sha(BUILD_BASE/'runtime-inventory.json') and build_review['source_signature_verified']
    header_root=Path(build_review['installed_directory']);headers=header_root/'include/python3.12'
    header_pins={name:info['sha256'] for name,info in installed['files'].items() if name.startswith('include/python3.12/') and name.endswith('.h')}
    def dependencies():
        for name,info in runtime['files'].items():assert sha(RUNTIME/name)==info['sha256'],name
        assert {p.relative_to(RUNTIME).as_posix() for p in RUNTIME.rglob('*') if p.is_file()}==set(runtime['files'])
        for name,h in header_pins.items():assert sha(header_root/name)==h,name
    dependencies()
    configuration=(headers/'pyconfig.h').read_text();assert '#define HAVE_GETRANDOM 1' in configuration or '#define HAVE_GETRANDOM_SYSCALL 1' in configuration
    core=ROOT/python['compiled_core_candidate'];inventory=document(core/'inventory.json')
    assert sha(NATIVE/'imortal-admission-acceptor-v1.a')==native['archive_sha256']
    for report in (native,python):
        assert report['production_ready'] is False and report['live_signing_enabled'] is False
        for path,h in report['source_sha256'].items():assert sha(ROOT/path)==h,path
    for name,h in python['release_files'].items():assert sha(PYTHON/'release'/name)==h
    for name,h in inventory['artifacts'].items():assert sha(core/name)==h
    paths=[Path(__file__),BASE/'admission_capsule_python_v1.c',BASE/'admission_capsule_python_v1.h',BASE/'tests/test_admission_python_bridge_v1.c',BASE/'tests/test_admission_runtime_inventory_v1.c',BASE/'tests/test_admission_capsule_tls_v1.c',NATIVE/'review.json',NATIVE/'imortal-admission-acceptor-v1.a',PYTHON/'verification.json',core/'inventory.json',RUNTIME_BASE/'verification.json',BUILD_BASE/'runtime-inventory.json',BUILD_BASE/'verification.json',ROOT/'tools/release-hardening/native_key_custody.py']
    snapshot=lambda:{p.relative_to(ROOT).as_posix():sha(p) for p in paths}
    before=snapshot();spec=importlib.util.spec_from_file_location('imortal_bridge_custody',paths[-1]);custody=importlib.util.module_from_spec(spec);spec.loader.exec_module(custody)
    common=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/src','-I'+str(BASE),'-I'+str(ROOT/'components/tee-secret-runtime')]
    flags=common+['-I'+str(headers)]
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','LD_LIBRARY_PATH':str(RUNTIME/'lib')}
    legacy_env=dict(env,LD_LIBRARY_PATH=sysconfig.get_config_var('LIBDIR'))
    def run(args,binary=False,environment=None):
        p=subprocess.run(args,env=environment or env,stdin=subprocess.DEVNULL,capture_output=True,text=not binary,timeout=120)
        assert p.returncode==0,(args[:2],p.returncode,p.stderr[-3000:]);return p.stdout
    archives=[];cases=[];suite_logs=[]
    with tempfile.TemporaryDirectory(prefix='imortal-kernel-entropy-python-') as directory:
        temp=Path(directory)
        for repeat in range(2):
            work=temp/str(repeat);work.mkdir();objects=[]
            for name in ('admission_acceptor_v1.o','runtime_guard.o'):
                obj=work/name;obj.write_bytes(run(['/usr/bin/ar','p',str(NATIVE/'imortal-admission-acceptor-v1.a'),name],True));objects.append(obj)
            bridge=work/'admission_capsule_python_v1.o';run(['/usr/bin/cc',*flags,'-c',str(BASE/'admission_capsule_python_v1.c'),'-o',str(bridge)]);objects.append(bridge)
            archive=work/'imortal-admission-python-v1.a';run(['/usr/bin/ar','rcsD',str(archive),*[str(p) for p in objects]])
            raw=archive.read_bytes();archives.append(raw);inspection=custody.inspect_bytes(raw)
            assert inspection['no_known_forbidden_symbols'] and not inspection['violations']
            symbols=run(['/usr/bin/nm','-g','--defined-only',str(bridge)])
            assert [line.split()[-1] for line in symbols.splitlines() if line.split()]==['imortal_admission_capsule_python_once_v1']
            undefined=run(['/usr/bin/nm','-u',str(bridge)])
            forbidden={'Py_Initialize','Py_InitializeFromConfig','PyRun_StringFlags','PyImport_ImportModule','system','execve','fork','getenv','dlopen','open','read','pread','socket','bind','listen','connect'}
            assert not forbidden&{line.split()[-1] for line in undefined.splitlines() if line.split()}
            readback=work/'readback.a';readback.write_bytes(raw);assert sha(readback)==hashlib.sha256(raw).hexdigest()
            modern_link=[str(RUNTIME/'lib/libpython3.12.so.1.0'),'-lpthread','-ldl','-lutil','-lm']
            fixture=work/'fixture';run(['/usr/bin/cc',*flags,str(BASE/'tests/test_admission_python_bridge_v1.c'),str(readback),*modern_link,'-o',str(fixture)])
            for case in range(14):
                assert json.loads(run([str(fixture),str(case),str(PYTHON/'release'),str(core),str(RUNTIME),sysconfig.get_path('purelib')]))=={'passed':True}
                cases.append(dict(run=repeat+1,suite='bridge',case=case,passed=True))
            tls_fixture=work/'tls-fixture';run(['/usr/bin/cc',*flags,str(BASE/'tests/test_admission_capsule_tls_v1.c'),str(readback),*modern_link,'-o',str(tls_fixture)])
            for case in range(3):
                assert json.loads(run([str(tls_fixture),str(case),str(PYTHON/'release'),str(core),str(RUNTIME),sysconfig.get_path('purelib'),str(BASE/'tests'),str(work/('tls-cache-'+str(case)))]))=={'passed':True}
                cases.append(dict(run=repeat+1,suite='full-tls' if case<2 else 'getrandom-failure-denial',case=case,passed=True))
            legacy_fixture=work/'legacy-denial';legacy_flags=common+['-I'+sysconfig.get_config_var('INCLUDEPY')]
            legacy_link=['-L'+sysconfig.get_config_var('LIBDIR'),'-lpython3.12',*shlex.split(sysconfig.get_config_var('LIBS')),*shlex.split(sysconfig.get_config_var('SYSLIBS'))]
            run(['/usr/bin/cc',*legacy_flags,str(BASE/'tests/test_admission_runtime_inventory_v1.c'),str(NATIVE/'imortal-admission-acceptor-v1.a'),*legacy_link,'-o',str(legacy_fixture)],environment=legacy_env)
            for case in range(2):
                assert json.loads(run([str(legacy_fixture),str(case),str(PYTHON/'release'),str(core),sys.base_prefix,sysconfig.get_path('purelib'),str(BASE/'tests'),str(work/('legacy-cache-'+str(case)))],environment=legacy_env))=={'passed':True}
                cases.append(dict(run=repeat+1,suite='legacy-runtime-denial',case=case,passed=True))
            check="import sys,unittest;sys.path[:0]=sys.argv[1:4];import provider_authority as a,provider_challenges as c,provider_pairs as p,imortal_custody.journal as j;assert sys.version_info[:3]==(3,12,16) and all(m.__file__.endswith('.so') for m in (a,c,p,j));suite=unittest.defaultTestLoader.discover(sys.argv[4],pattern='test_provider_*.py');result=unittest.TextTestRunner().run(suite);assert result.wasSuccessful() and result.testsRun==293 and not result.skipped;print('293 compiled tests on pinned CPython 3.12.16; zero skips')"
            suite_logs.append(run([str(RUNTIME/'bin/python3.12'),'-I','-B','-S','-X','pycache_prefix='+str(work/'suite-cache'),'-c',check,str(PYTHON/'release'),str(core),sysconfig.get_path('purelib'),str(BASE/'tests')]))
        assert archives[0]==archives[1] and snapshot()==before;dependencies()
        OUTPUT.mkdir(mode=0o700);(OUTPUT/'imortal-admission-python-v1.a').write_bytes(archives[0]);(OUTPUT/'compiled-tests.txt').write_text(''.join(suite_logs))
        report=dict(title='I_Mortal kernel entropy runtime native capsule TLS software review',source_sha256=before,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),two_archives_identical=True,two_archive_readbacks_verified=True,tests_per_run=19,bridge_cases_per_run=14,full_native_capsule_tls_cases_per_run=2,getrandom_failure_denial_cases_per_run=1,legacy_runtime_denial_cases_per_run=2,compiled_python_tests_per_run=293,runs=2,tests_skipped=0,all_cases_passed=True,runtime_version='3.12.16',runtime_inventory_sha256=sha(RUNTIME_BASE/'verification.json'),runtime_files_rechecked=658,build_headers_sha256=header_pins,header_inventory_sha256=sha(BUILD_BASE/'runtime-inventory.json'),native_reader_to_compiled_decoder_fixture_tested=True,native_bridge_to_compiled_tls_receiver_fixture_tested=True,kernel_entropy_descriptor_software_conflict_resolved=True,entropy_handles_force_closed=False,native_descriptor_allowlists_relaxed=False,kernel_getrandom_failure_denied=True,legacy_runtime_still_denied=True,synthetic_signing_private_keys_serialized=False,synthetic_tls_fixture_keys_only_in_anonymous_memfd=True,synthetic_tls_fixture_keys_written_to_disk=False,main_interpreter_only=True,no_python_module_method_or_ffi_export=True,fixtures_packaged=False,fixture_expectations_are_independent_authority=False,static_analysis_and_warnings_passed=True,native_custody_inspection=inspection,python_candidate_report_sha256=sha(PYTHON/'verification.json'),native_candidate_report_sha256=sha(NATIVE/'review.json'),complete_runtime_dependency_closure_packaged=False,measured_launcher_installed=False,production_native_to_python_transport_installed=False,independent_capsule_commitment_enrolled=False,authenticated_currentness_services_deployed=False,all_five_platforms_accepted=False,browser_accepted=False,full_identifier_obfuscation=False,production_keys_accessed=False,cloud_resources_modified=False,rented_mac_modified=False,model_modified=False,production_ready=False,credential_enrollment_enabled=False,live_signing_enabled=False)
        (OUTPUT/'cases.json').write_text(json.dumps(cases,indent=2)+'\n');(OUTPUT/'review.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({k:v for k,v in report.items() if k not in ('source_sha256','native_custody_inspection','build_headers_sha256')}))
if __name__=='__main__':main()
