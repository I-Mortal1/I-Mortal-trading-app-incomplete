"""Operator-only unpacked candidate checks; not production runtime/device acceptance."""
import argparse,hashlib,importlib.util,json,os,re,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module

def verify(candidate,output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_VERIFICATION_REQUIRED')
    for p in (candidate,output):
        if not p.is_absolute() or p.resolve()!=p or not p.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_REQUIRED')
    if output.exists():raise ValueError('FRESH_VERIFICATION_OUTPUT_REQUIRED')
    output.mkdir(mode=0o700)
    m=load('receiver_roots_builder',Path(__file__).with_name('assemble_receiver_roots.py'))
    before={str(p.relative_to(ROOT)):m.sha(m.read(p)) for p in (Path(__file__).resolve(),Path(__file__).with_name('assemble_receiver_roots.py').resolve())}
    build=json.loads(m.read(candidate/'build-review.json'));manifest=json.loads(m.pinned(candidate/'manifest.json',build['manifest_sha256']))
    m.pinned(candidate/'receiver-roots.squashfs',build['image_sha256'])
    if manifest['production_ready'] is not False or build['two_builds_identical'] is not True:raise ValueError('UNAPPROVED_REPRODUCIBLE_CANDIDATE_REQUIRED')
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONPYCACHEPREFIX':'/tmp/imortal-unpacked-receiver-tests'}
    with tempfile.TemporaryDirectory(prefix='imortal-receiver-unpacked-') as tmp:
        work=Path(tmp);work.chmod(0o700);root=work/'root'
        subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(root),str(candidate/'receiver-roots.squashfs')],check=True,capture_output=True,timeout=120,env=env)
        m.tree(root,manifest['files'],manifest['empty_directories'])
        js=root/'roots/node/opt/imortal-receiver/components/local-trading-agent/src'
        counts=[]
        for test,variable,module,count in [('model-receiver-native-driver','IMORTAL_NATIVE_DRIVER_TEST_ENTRY','model-receiver-native-driver',27),('model-receiver-lease-bridge','IMORTAL_LEASE_BRIDGE_TEST_ENTRY','model-receiver-lease-bridge',24),('model-receiver-principal-binding','IMORTAL_PRINCIPAL_BINDING_TEST_ENTRY','model-receiver-principal-binding',24)]:
            result=subprocess.run(['/usr/bin/node','--test','--test-reporter=tap',str(ROOT/'components/local-trading-agent/tests'/(test+'.test.mjs'))],env={**env,variable:(js/(module+'.mjs')).as_uri()},cwd=ROOT,capture_output=True,text=True,timeout=45)
            (output/(test+'.tap')).write_text(result.stdout+result.stderr)
            if result.returncode or not re.search(r'^# pass '+str(count)+r'$',result.stdout,re.M) or not re.search(r'^# skipped 0$',result.stdout,re.M):raise ValueError('UNPACKED_JS_TESTS_FAILED')
            counts.append(dict(module=module,passed=count,skipped=0))
        application=root/'roots/python/opt/imortal-components/application';libraries=root/'roots/python/opt/imortal-components/libraries'
        code="import sys,unittest,json;from pathlib import Path;app=Path("+repr(str(application))+");lib=Path("+repr(str(libraries))+");sys.path[:0]=[str(app),str(lib),"+repr(str(ROOT/'components/tee-wallet-custody/tests'))+","+repr(str(ROOT/'components/model-principal-resolver/tests'))+"];import imortal_model_principal as m,imortal_principal_projection as p,cryptography;assert Path(m.__file__).parent==app and Path(p.__file__).parent==app and Path(cryptography.__file__).is_relative_to(lib);assert len(p.projection_challenge(bytes(352),bytes(1112))['request_digest'])==32;result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromName('test_model_principal'));assert result.testsRun==21 and not result.skipped;loaded=[v for n,v in sys.modules.items() if n=='imortal_custody' or n.startswith('imortal_custody.')];assert loaded and all(Path(v.__file__).is_relative_to(app) and str(v.__file__).endswith('.so') for v in loaded);print(json.dumps(dict(custody_modules=len(loaded),compiled_new_modules=2,passed=21,skipped=0)));sys.exit(not result.wasSuccessful())"
        result=subprocess.run([sys.executable,'-I','-S','-B','-X','pycache_prefix='+str(work/'python-cache'),'-c',code],env=env,cwd=work,capture_output=True,text=True,timeout=120)
        (output/'compiled-python-tests.txt').write_text(result.stdout+result.stderr)
        if result.returncode:raise ValueError('UNPACKED_COMPILED_PYTHON_TESTS_FAILED')
        python_result=json.loads(result.stdout.strip().splitlines()[-1])
        # Static version checks only. The selected packaged interpreter and
        # its whole loader/dlopen environment are not executed/accepted here.
        libc=root/'roots/python/lib/x86_64-linux-gnu/libc.so.6'
        info=lambda p:subprocess.run(['/usr/bin/readelf','--version-info',str(p)],capture_output=True,text=True,check=True,env=env).stdout
        provided=set(re.findall(r'Name: (GLIBC_[A-Za-z0-9_.]+)',info(libc)));abi={}
        for n in ('imortal_model_principal','imortal_principal_projection'):
            extensions=list(application.glob(n+'.*.so'))
            if len(extensions)!=1:raise ValueError('EXACT_COMPILED_MODULE_REQUIRED')
            needed=set(re.findall(r'Name: (GLIBC_[A-Za-z0-9_.]+)',info(extensions[0])))
            if not needed<=provided:raise ValueError('PACKAGED_LIBC_VERSION_UNSATISFIED')
            abi[n]=sorted(needed)
        # Link the exact unpacked archive into a TEST executable. This is not
        # a production launcher and is never written into the image.
        fixture=load('unpacked_bootstrap_fixture',ROOT/'components/tee-secret-runtime/test_receiver_projection_bootstrap.py')
        fixture.prepare_projection(work/'projection.bin')
        helper_source=ROOT/'components/local-trading-agent/tests/native-projection-bootstrap-peer.mjs'
        helper=helper_source.read_text()
        for n in ('model-receiver-native-driver','model-receiver-lease-bridge','model-receiver-principal-binding'):
            old='../src/'+n+'.mjs'
            if helper.count(old)!=1:raise ValueError('EXACT_OPERATOR_HELPER_REQUIRED')
            helper=helper.replace(old,(js/(n+'.mjs')).as_uri())
        helper_path=work/'peer.mjs';helper_path.write_text(helper)
        archive=root/'build-inputs/native/receiver-bootstrap.a';base=ROOT/'components/tee-secret-runtime';runner=work/'runner'
        command=['cc','-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-DIMORTAL_PRINCIPAL_FIXTURE_PATH='+json.dumps(str(work/'projection.bin')),'-DIMORTAL_NODE_TEST_PATH='+json.dumps(str(helper_path)),'-DIMORTAL_NATIVE_DRIVER_ENTRY='+json.dumps((js/'model-receiver-principal-binding.mjs').as_uri()),'tests/test_receiver_projection_bootstrap.c',str(archive),'-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(runner)]
        built=subprocess.run(command,cwd=base,env=env,capture_output=True,text=True,timeout=90)
        (output/'archive-link.txt').write_text(built.stdout+built.stderr)
        if built.returncode:raise ValueError('UNPACKED_ARCHIVE_LINK_FAILED')
        for iteration in range(2):
            for case in (0,3,13,26,31,37,38,47,53):
                result=subprocess.run([str(runner),str(case)],env=env,capture_output=True,timeout=20)
                if result.returncode or result.stdout or result.stderr:raise ValueError('UNPACKED_NATIVE_CASE_FAILED:'+str(case)+':'+result.stderr.decode(errors='replace')[:800])
        m.tree(root,manifest['files'],manifest['empty_directories'])
    m.pinned(candidate/'receiver-roots.squashfs',build['image_sha256']);m.pinned(candidate/'manifest.json',build['manifest_sha256'])
    for n,h in before.items():m.pinned(ROOT/n,h)
    result=dict(scope='unpacked-receiver-components-under-host-runtimes-software-only',source_sha256=before,js_checks=counts,compiled_python_checks=python_result,native_archive_link_and_integration_checks=18,total_runtime_checks=114,packaged_libc_version_sets_cover_new_extensions=abi,candidate_tree_unchanged_after_tests=True,host_runtimes_used=True,packaged_interpreters_whole_runtime_accepted=False,root_directories_are_kernel_isolation=False,production_launcher_linked=False,actual_services_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (output/'review.json').write_text(json.dumps(result,indent=2)+'\n');return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--candidate',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();print(json.dumps(verify(args.candidate,args.output)))
