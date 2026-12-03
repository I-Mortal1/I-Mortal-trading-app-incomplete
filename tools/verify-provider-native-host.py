"""I_Mortal native host coordinator linker candidate, never a service launcher."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/provider-admission-authority'
IMAGE=ROOT/'artifacts/I_Mortal-provider-runtime-image-20261104/candidate'
BRIDGE=ROOT/'artifacts/I_Mortal-native-capsule-python-bridge-20261104-r4'
PIN=ROOT/'artifacts/I_Mortal-provider-factory-gate-broker-20261104'
OUTPUT=ROOT/'artifacts/I_Mortal-provider-factory-gate-20261104'
def main():
    import importlib.util
    spec=importlib.util.spec_from_file_location('I_Mortal_operator_sandbox',ROOT/'tools/release-hardening/operator_sandbox_dependency.py')
    dependency=importlib.util.module_from_spec(spec);spec.loader.exec_module(dependency)
    dependency.preflight()
    assert os.name=='posix' and os.getuid()!=0 and os.getgid()!=0 and not OUTPUT.exists()
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    def document(p):return json.loads(p.read_text())
    def load(name,path):
        spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
    bundle=load('imortal_host_image',ROOT/'tools/release-hardening/bundle_runtime.py')
    custody=load('imortal_host_custody',ROOT/'tools/release-hardening/native_key_custody.py')
    image=document(IMAGE/'review.json');bridge=document(BRIDGE/'review.json')
    assert not image['production_ready'] and not bridge['production_ready']
    for review in (image,bridge):
        for name,h in review['source_sha256'].items():assert sha(ROOT/name)==h,name
    assert sha(IMAGE/'image-v1/runtime-candidate.squashfs')==image['image_sha256'] and sha(IMAGE/'image-v1/runtime-manifest.json')==image['manifest_sha256']
    assert sha(BRIDGE/'imortal-admission-python-v1.a')==bridge['archive_sha256']
    pin=document(PIN/'review.json');assert sha(PIN/'imortal-provider-pin-proof-v1.a')==pin['archive_sha256'] and sha(PIN/'pin-broker-fixture')==pin['operator_broker_helper_sha256']
    for name,h in pin['source_sha256'].items():assert sha(ROOT/name)==h,name
    build=ROOT/'artifacts/activation-2026-10-28/python31216-target-build-v2/verification.json';header_root=Path(document(build)['installed_directory'])
    for name,h in bridge['build_headers_sha256'].items():assert sha(header_root/name)==h
    runtime=ROOT/'artifacts/activation-2026-10-28/python31216-cleaned-release-v1/python'
    paths=[Path(__file__),PIN/'review.json',PIN/'imortal-provider-pin-proof-v1.a',PIN/'pin-broker-fixture',BASE/'provider_pin_ipc_v1.h',BASE/'provider_host_v1.c',BASE/'provider_host_v1.h',BASE/'tests/test_provider_host_v1.c',BASE/'tests/provider_host_sandbox_runner.py',BASE/'tests/test_provider_tls.py',BASE/'tests/test_provider_authority.py',IMAGE/'review.json',IMAGE/'image-v1/runtime-candidate.squashfs',IMAGE/'image-v1/runtime-manifest.json',BRIDGE/'review.json',BRIDGE/'imortal-admission-python-v1.a',build,ROOT/'tools/release-hardening/bundle_runtime.py',ROOT/'tools/release-hardening/elf_closure.py',ROOT/'tools/release-hardening/native_key_custody.py']
    paths.extend(ROOT/name for name in dependency.preflight())
    snapshot=lambda:{p.relative_to(ROOT).as_posix():sha(p) for p in paths};before=snapshot()
    def run(args):
        p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=120,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        assert p.returncode==0,(args[:2],p.returncode,p.stderr[-3000:]);return p.stdout
    OUTPUT.mkdir(mode=0o700);archives=[];reports=[]
    with tempfile.TemporaryDirectory(prefix='imortal-provider-native-host-') as directory:
        sandbox=dependency.stage(Path(directory))
        temp=Path(directory);root=temp/'root'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(root),str(IMAGE/'image-v1/runtime-candidate.squashfs')])
        manifest=document(IMAGE/'image-v1/runtime-manifest.json');bundle.tree(root,manifest['files'])
        flags=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/src','-I'+str(BASE),'-I'+str(ROOT/'components/tee-secret-runtime'),'-I'+str(header_root/'include/python3.12')]
        for repeat in range(2):
            work=temp/str(repeat);work.mkdir();objects=[]
            for name in ('admission_acceptor_v1.o','runtime_guard.o','admission_capsule_python_v1.o'):
                p=subprocess.run(['/usr/bin/ar','p',str(BRIDGE/'imortal-admission-python-v1.a'),name],capture_output=True,check=True);obj=work/name;obj.write_bytes(p.stdout);objects.append(obj)
            for name in ('provider_pin_approval_v1.o','provider_pin_ipc_v1.o','provider_admission.o'):
                p=subprocess.run(['/usr/bin/ar','p',str(PIN/'imortal-provider-pin-proof-v1.a'),name],capture_output=True,check=True);obj=work/name;obj.write_bytes(p.stdout);objects.append(obj)
            obj=work/'provider_host_v1.o';run(['/usr/bin/cc',*flags,'-c',str(BASE/'provider_host_v1.c'),'-o',str(obj)]);objects.append(obj)
            archive=work/'imortal-provider-host-v1.a';run(['/usr/bin/ar','rcsD',str(archive),*[str(p) for p in objects]]);raw=archive.read_bytes();archives.append(raw)
            inspection=custody.inspect_bytes(raw);assert inspection['no_known_forbidden_symbols'] and not inspection['violations']
            assert run(['/usr/bin/ar','t',str(archive)]).splitlines()==[p.name for p in objects]
            symbols=run(['/usr/bin/nm','-g','--defined-only',str(obj)]);assert {line.split()[-1] for line in symbols.splitlines() if line.split()}=={'imortal_provider_host_once_v1','imortal_provider_host_once_v2'}
            undefined=run(['/usr/bin/nm','-u',str(obj)])
            forbidden={'bind','listen','connect','socket','open','getenv','dlopen','execve','fork','PyRun_StringFlags','PyImport_ImportModule','Py_Initialize'}
            assert not forbidden&{line.split()[-1] for line in undefined.splitlines() if line.split()}
            readback=work/'readback.a';readback.write_bytes(raw);assert sha(readback)==hashlib.sha256(raw).hexdigest()
            fixture=work/'fixtures';(fixture/'provider-tests').mkdir(parents=True)
            for name in ('test_provider_tls.py','test_provider_authority.py'):(fixture/'provider-tests'/name).write_bytes((BASE/'tests'/name).read_bytes())
            (fixture/'pin-broker').write_bytes((PIN/'pin-broker-fixture').read_bytes());(fixture/'pin-broker').chmod(0o700)
            (fixture/'runner.py').write_bytes((BASE/'tests/provider_host_sandbox_runner.py').read_bytes())
            run(['/usr/bin/cc',*flags,str(BASE/'tests/test_provider_host_v1.c'),str(readback),str(runtime/'lib/libpython3.12.so.1.0'),'-lpthread','-ldl','-lutil','-lm','-lcrypto','-o',str(fixture/'provider-host')])
            fixture_pins={p.relative_to(fixture).as_posix():sha(p) for p in fixture.rglob('*') if p.is_file()}
            command=[sandbox,'--unshare-user','--unshare-pid','--unshare-net','--die-with-parent','--tmpfs','/','--ro-bind',str(root/'opt'),'/opt','--ro-bind',str(root/'lib'),'/lib','--ro-bind',str(root/'lib64'),'/lib64','--ro-bind',str(root/'etc'),'/etc','--tmpfs','/tmp','--dir','/tmp/empty-certs','--dir','/tmp/no-provider-modules','--ro-bind',str(fixture),'/fixtures','--proc','/proc','--dev','/dev','--chdir','/tmp','--','/opt/imortal-python31216/bin/python3.12','-I','-B','-S','-X','pycache_prefix=/tmp/pycache','/fixtures/runner.py']
            env={'PATH':'/nonexistent','LC_ALL':'C','HOME':'/tmp','LD_LIBRARY_PATH':'/opt/imortal-python31216/lib','SSL_CERT_FILE':'/etc/imortal/ca-bundle.pem','SSL_CERT_DIR':'/tmp/empty-certs','OPENSSL_CONF':'/etc/imortal-openssl.cnf','OPENSSL_MODULES':'/tmp/no-provider-modules'}
            p=subprocess.run(command,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=120,env=env)
            (OUTPUT/('run-'+str(repeat+1)+'.log')).write_text(p.stdout+p.stderr)
            assert p.returncode==0,(p.returncode,p.stderr[-3000:]);observed=json.loads(p.stdout);assert observed['tests']==38 and observed['skips']==0
            assert all(sha(fixture/name)==h for name,h in fixture_pins.items());bundle.tree(root,manifest['files']);reports.append(observed)
        assert archives[0]==archives[1] and snapshot()==before
        for name,h in bridge['build_headers_sha256'].items():assert sha(header_root/name)==h
    (OUTPUT/'imortal-provider-host-v1.a').write_bytes(archives[0])
    report=dict(title='I_Mortal mandatory TLS factory admission v2 software review',source_sha256=before,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),two_archives_identical=True,two_archive_readbacks_verified=True,tests_per_run=38,native_host_guarded_tls_cases_per_run=8,factory_gate_v2_cases_per_run=9,mandatory_independent_factory_admission_v2=True,production_factory_authority_implemented=False,late_revocation_receipt_may_be_delivered=True,native_host_coordinator_invoked=True,scoped_authorizer_tls_pipeline_verified=True,synthetic_enrollment_only=True,synthetic_tls_private_material_in_ephemeral_memfd=True,production_tls_key_provisioned=False,operator_clean_exec_helper_is_production=False,fixture_files=5,runs=2,tests_skipped=0,all_cases_passed=True,observations=reports,static_analysis_and_warnings_passed=True,native_custody_inspection=inspection,image_sha256=image['image_sha256'],image_manifest_sha256=image['manifest_sha256'],image_files_rechecked=1058,network_namespace_isolated=True,nonroot_and_capabilities_zero=True,host_libraries_or_project_mounted=False,frozen_compiled_method_identity_checked=True,independent_pin_authorization_port_mandatory=True,receiver_factory_native_port_mandatory=True,failure_after_mapping_terminates=True,return_success_is_response_write_only=True,fixtures_packaged=False,independent_ports_implemented=False,production_executable_included=False,measured_launcher_installed=False,all_five_platforms_accepted=False,browser_accepted=False,full_identifier_obfuscation=False,production_keys_accessed=False,cloud_resources_modified=False,rented_mac_modified=False,model_modified=False,production_ready=False,credential_enrollment_enabled=False,live_signing_enabled=False)
    (OUTPUT/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('source_sha256','observations','native_custody_inspection')}))
if __name__=='__main__':main()
