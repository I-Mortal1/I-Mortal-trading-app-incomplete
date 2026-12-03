"""I_Mortal closed provider runtime candidate builder; never deploy or activate."""
import hashlib,importlib.util,json,os,shutil,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'components/provider-admission-authority'
OUTPUT=ROOT/'artifacts/I_Mortal-provider-runtime-image-20261104/candidate'
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    import importlib.util
    spec=importlib.util.spec_from_file_location('I_Mortal_operator_sandbox',ROOT/'tools/release-hardening/operator_sandbox_dependency.py')
    dependency=importlib.util.module_from_spec(spec);spec.loader.exec_module(dependency)
    dependency.preflight()
    assert os.name=='posix' and os.getuid()!=0 and os.getgid()!=0 and not OUTPUT.exists()
    def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
    def document(path):return json.loads(path.read_text())
    bundle=load('imortal_provider_bundle',ROOT/'tools/release-hardening/bundle_runtime.py');elf=bundle.elf
    profile=load('imortal_provider_profile',BASE/'runtime_image_profile.py')
    bridge=ROOT/'artifacts/I_Mortal-native-capsule-python-bridge-20261104-r4';bridge_review=document(bridge/'review.json')
    provider=ROOT/'artifacts/I_Mortal-provider-capsule-receiver-20261104/candidate';provider_review=document(provider/'verification.json')
    core=ROOT/provider_review['compiled_core_candidate'];core_review=document(core/'inventory.json')
    runtime_base=ROOT/'artifacts/activation-2026-10-28/python31216-cleaned-release-v1';runtime=runtime_base/'python'
    runtime_review=document(runtime_base/'verification.json')
    previous=document(ROOT/'artifacts/runtime-assembly-renewal-20261031/build-inputs.json')
    component_image=Path(previous['component_image']);component_manifest=Path(previous['component_manifest']);old=document(component_manifest)
    assert sha(component_image)==previous['component_image_pin'] and sha(component_manifest)==previous['component_manifest_pin']
    assert sha(provider/'verification.json')==bridge_review['python_candidate_report_sha256'] and sha(runtime_base/'verification.json')==bridge_review['runtime_inventory_sha256']
    for review in (bridge_review,provider_review):
        assert not review['production_ready'] and not review['live_signing_enabled']
        for path,pin in review['source_sha256'].items():assert sha(ROOT/path)==pin,path
    for name,pin in core_review['artifacts'].items():assert sha(core/name)==pin
    for name,pin in provider_review['release_files'].items():assert sha(provider/'release'/name)==pin
    sdk_review=ROOT/'artifacts/activation-2026-10-28/noble-build-environment-v2/sdk-verification-v2.json';sdk=Path(document(sdk_review)['rootfs'])
    inputs=[Path(__file__),BASE/'runtime_image_profile.py',BASE/'tests/test_runtime_image_profile.py',BASE/'tests/runtime_image_sandbox_runner.py',BASE/'tests/test_admission_python_bridge_v1.c',BASE/'tests/test_admission_capsule_tls_v1.c',ROOT/'tools/release-hardening/bundle_runtime.py',ROOT/'tools/release-hardening/elf_closure.py',bridge/'review.json',bridge/'imortal-admission-python-v1.a',provider/'verification.json',core/'inventory.json',runtime_base/'verification.json',component_image,component_manifest,sdk_review]
    test_names=('authority','challenges','pairs','hsm','signing_claims','tls','accepted_tls','inherited_tls','capsule','capsule_receiver')
    inputs.extend(BASE/'tests'/('test_provider_'+name+'.py') for name in test_names)
    inputs.extend(ROOT/name for name in dependency.preflight())
    snapshot=lambda:{p.relative_to(ROOT).as_posix():sha(p) for p in inputs}
    before=snapshot();OUTPUT.mkdir(mode=0o700)
    def write(path,value):path.write_text(json.dumps(value,indent=2)+'\n')
    def run(args,timeout=120):
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=timeout,
                                    env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError('PROVIDER_IMAGE_HELPER_FAILED') from None
        if result.returncode:
            raise RuntimeError('PROVIDER_IMAGE_HELPER_FAILED')
    with tempfile.TemporaryDirectory(prefix='imortal-provider-image-') as directory:
        sandbox=dependency.stage(Path(directory))
        temp=Path(directory);old_tree=temp/'old';run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(old_tree),str(component_image)])
        elf.inventory(old_tree,old)
        libraries={name:pin for name,pin in old['files'].items() if name.startswith('libraries/')}
        selected=profile.select_runtime_components(core_review['artifacts'],provider_review['release_files'],libraries)
        roots={'core':core,'providers':provider/'release','libraries':old_tree}
        entries={name:(roots[kind]/source,pin) for name,(kind,source,pin) in selected.items()}
        rows=bundle.stage(entries,temp/'components')
        components=OUTPUT/'components';components.mkdir(mode=0o700)
        new_manifest=components/'candidate-manifest.json';write(new_manifest,dict(protocol='imortal-provider-components-candidate-v1',files={n:v['sha256'] for n,v in rows.items()},file_modes={n:v['mode'] for n,v in rows.items()},first_party_runtime_source_included=False,device_host_included=False,third_party_source_and_licenses_preserved=True,production_ready=False,live_signing_enabled=False))
        new_image=components/'provider-components.squashfs'
        run(['/usr/bin/mksquashfs',str(temp/'components'),str(new_image),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'],300)
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(temp/'component-readback'),str(new_image)]);bundle.tree(temp/'component-readback',rows)
        closure=OUTPUT/'closure';elf.build(runtime=runtime,runtime_inventory=runtime_base/'verification.json',components=temp/'component-readback',component_manifest=new_manifest,sdk=sdk,output=closure)
        args=dict(runtime=runtime,runtime_inventory=runtime_base/'verification.json',runtime_pin=sha(runtime_base/'verification.json'),component_image=new_image,component_image_pin=sha(new_image),component_manifest=new_manifest,component_manifest_pin=sha(new_manifest),closure=closure,closure_pin=sha(closure/'closure.json'),trust=Path(previous['trust']),trust_pin=previous['trust_pin'],openssl_config=Path(previous['openssl_config']),openssl_pin=previous['openssl_pin'])
        results=[bundle.build(**args,output=OUTPUT/name) for name in ('image-v1','image-repro')]
        assert all(results[0][key]==results[1][key] for key in ('image_sha256','manifest_sha256','files_verified'))
        root=temp/'runtime';run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(root),str(OUTPUT/'image-v1/runtime-candidate.squashfs')])
        manifest=document(OUTPUT/'image-v1/runtime-manifest.json');bundle.tree(root,manifest['files'])
        fixture=temp/'fixtures';(fixture/'bin').mkdir(parents=True);(fixture/'provider-tests').mkdir()
        for name in test_names:shutil.copyfile(BASE/'tests'/('test_provider_'+name+'.py'),fixture/'provider-tests'/('test_provider_'+name+'.py'))
        shutil.copyfile(BASE/'tests/runtime_image_sandbox_runner.py',fixture/'runner.py')
        installed=Path(document(ROOT/'artifacts/activation-2026-10-28/python31216-target-build-v2/verification.json')['installed_directory'])
        flags=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/src','-I'+str(BASE),'-I'+str(installed/'include/python3.12')]
        for source,name in [('test_admission_python_bridge_v1.c','bridge'),('test_admission_capsule_tls_v1.c','full-tls')]:
            run(['/usr/bin/cc',*flags,str(BASE/'tests'/source),str(bridge/'imortal-admission-python-v1.a'),str(runtime/'lib/libpython3.12.so.1.0'),'-lpthread','-ldl','-lutil','-lm','-o',str(fixture/'bin'/name)])
        fixture_pins={p.relative_to(fixture).as_posix():sha(p) for p in fixture.rglob('*') if p.is_file()}
        command=[sandbox,'--unshare-user','--unshare-pid','--unshare-net','--die-with-parent','--tmpfs','/',
            '--ro-bind',str(root/'opt'),'/opt','--ro-bind',str(root/'lib'),'/lib','--ro-bind',str(root/'lib64'),'/lib64','--ro-bind',str(root/'etc'),'/etc',
            '--tmpfs','/tmp','--dir','/tmp/empty-certs','--dir','/tmp/no-provider-modules','--ro-bind',str(fixture),'/fixtures','--proc','/proc','--dev','/dev','--chdir','/tmp','--',
            '/opt/imortal-python31216/bin/python3.12','-I','-B','-S','-X','pycache_prefix=/tmp/pycache','/fixtures/runner.py']
        env={'PATH':'/nonexistent','LC_ALL':'C','HOME':'/tmp','LD_LIBRARY_PATH':'/opt/imortal-python31216/lib','SSL_CERT_FILE':'/etc/imortal/ca-bundle.pem','SSL_CERT_DIR':'/tmp/empty-certs','OPENSSL_CONF':'/etc/imortal-openssl.cnf','OPENSSL_MODULES':'/tmp/no-provider-modules'}
        completed=subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True, timeout=180, env=env)
        (OUTPUT/'isolated-tests.log').write_text(
            'ISOLATED_TEST_PROCESS_FAILED\n' if completed.returncode else 'ISOLATED_TEST_PROCESS_COMPLETED\n',
            encoding='utf-8')
        if completed.returncode:
            raise RuntimeError('ISOLATED_TEST_PROCESS_FAILED')
        observed=json.loads(completed.stdout);assert observed['compiled_tests']==293 and len(observed['native_cases'])==17 and observed['skips']==0
        bundle.tree(root,manifest['files']);elf.inventory(old_tree,old)
        assert all(sha(fixture/name)==pin for name,pin in fixture_pins.items()) and snapshot()==before
        write(OUTPUT/'fixture-manifest.json',fixture_pins)
        report=dict(title='I_Mortal provider immutable user-space image software review',source_sha256=before,image_sha256=results[0]['image_sha256'],manifest_sha256=results[0]['manifest_sha256'],two_images_identical=True,two_manifests_identical=True,files_verified=results[0]['files_verified'],core_modules=130,provider_modules=3,device_host_excluded=True,library_files=len(libraries),compiled_tests=293,native_cases=17,skips=0,observation=observed,all_imports_from_one_image=True,host_libraries_bound=False,full_project_or_home_mounted=False,network_namespace_isolated=True,nonroot_and_capabilities_zero=True,fixture_files=len(fixture_pins),fixture_source_included_in_image=False,production_host_entrypoint_included=False,independent_expected_state_enrolled=False,complete_runtime_dependency_provenance_accepted=False,production_kernel_sandbox_accepted=False,all_five_platforms_accepted=False,browser_accepted=False,full_identifier_obfuscation=False,cloud_resources_modified=False,production_keys_accessed=False,model_modified=False,production_ready=False,credential_enrollment_enabled=False,live_signing_enabled=False)
        write(OUTPUT/'review.json',report);print(json.dumps({k:v for k,v in report.items() if k not in ('source_sha256','observation')}))
if __name__=='__main__':main()
