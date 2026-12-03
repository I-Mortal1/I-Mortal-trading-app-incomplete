"""Operator-only source/compiled transport checks; no production authority."""
import hashlib,importlib.util,json,os,signal,subprocess,sys,tempfile,time,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
def h(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def main():
    import Cython,setuptools
    assert os.geteuid()!=0 and (Cython.__version__,setuptools.__version__)==('3.1.4','80.9.0')
    out=ROOT/'artifacts/principal-bootstrap-held-channel-20261102';out.mkdir(exist_ok=True);compiled=out/'compiled-final'
    if compiled.exists():raise ValueError('FRESH_COMPILED_OUTPUT_REQUIRED')
    compiled.mkdir()
    source=ROOT/'components/model-principal-resolver/principal_bootstrap_hold.py';case=ROOT/'components/model-principal-resolver/tests/principal_bootstrap_hold_case.py'
    names=[source,case,Path(__file__).resolve()];pins={p.relative_to(ROOT).as_posix():h(p) for p in names}
    hardener=load('principal_request_hardener',ROOT/'tools/release-hardening/harden-python.py')
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONPYCACHEPREFIX':'/tmp/imortal-principal-request-build'}
    with tempfile.TemporaryDirectory(prefix='imortal-principal-request-') as tmp:
        work=Path(tmp);staged=work/'principal_bootstrap.py';staged.write_bytes(source.read_bytes());setup=work/'setup.py'
        setup.write_text("from setuptools import setup,Extension\nfrom Cython.Build import cythonize\nfrom Cython.Compiler import Options\nOptions.docstrings=False\n"+hardener.BUILD_EXT_PROFILE+"setup(name='imortal-principal-request-review',cmdclass={'build_ext':NoRuntimeSearchPathBuild},ext_modules=cythonize([Extension('imortal_principal_bootstrap',["+repr(str(staged))+"],extra_compile_args=['-O2','-g0','-fvisibility=hidden'])],compiler_directives={'language_level':3,'annotation_typing':False,'binding':True,'embedsignature':False,'emit_code_comments':False}))\n")
        result=subprocess.run([sys.executable,'-B',str(setup),'build_ext','--build-lib',str(compiled),'--build-temp',str(work/'objects')],cwd=work,env=env,capture_output=True,timeout=120)
        if result.returncode:raise ValueError('PRINCIPAL_REQUEST_BUILD_FAILED')
    extensions=list(compiled.glob('*.so'));assert len(extensions)==1
    subprocess.run(['strip','--strip-unneeded',str(extensions[0])],check=True,env=env)
    dynamic=subprocess.run(['readelf','-d',str(extensions[0])],capture_output=True,text=True,check=True,env=env).stdout
    assert '(RPATH)' not in dynamic and '(RUNPATH)' not in dynamic
    fixture=load('principal_bootstrap_case',case)
    for selected in [source,extensions[0]]:
        for number in range(25):
            pid=os.fork()
            if not pid:
                try:sys.argv=[str(case),str(selected),str(number)];fixture.main()
                except BaseException:traceback.print_exc();os._exit(1)
                os._exit(0)
            deadline=time.monotonic()+30
            while True:
                got,status=os.waitpid(pid,os.WNOHANG)
                if got:break
                if time.monotonic()>deadline:
                    os.kill(pid,signal.SIGKILL);os.waitpid(pid,0);raise ValueError('PRINCIPAL_REQUEST_CASE_TIMEOUT')
                time.sleep(.02)
            if status!=0:raise ValueError(f'PRINCIPAL_REQUEST_CASE_FAILED:{selected.suffix}:{number}')
        print('source cases=25' if selected==source else 'compiled cases=25',flush=True)
    assert pins=={p.relative_to(ROOT).as_posix():h(p) for p in names}
    report=dict(scope='direct-principal-native-bootstrap-and-role-hold-software-only',source_sha256=pins,source_cases=25,compiled_cases=25,total_cases=50,actual_supervised_hold_cases=2,connected_channel_during_hold_tested=True,retained_descriptor_closed_after_interruption=True,actual_encrypted_resolver_used=True,compiled_resolver_and_projection_used=True,actual_kernel_credentials_and_rights_tested=True,synthetic_signer_only=True,compiled_artifact={extensions[0].relative_to(out).as_posix():h(extensions[0])},rpath_absent=True,full_identifier_obfuscation=False,complete_runtime_packaged=False,production_bootstrap_installed=False,independent_peers_and_services_accepted=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
