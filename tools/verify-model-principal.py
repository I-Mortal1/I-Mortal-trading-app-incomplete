"""Operator-only offline source/native-candidate tests; no deployment authority."""
import hashlib, importlib.util, json, os, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE='components/model-principal-resolver/model_principal.py'
ARTIFACT=ROOT/'artifacts/model-principal-resolver-20261102'

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def main():
    import Cython,setuptools
    if os.name!='posix' or os.geteuid()==0 or (Cython.__version__,setuptools.__version__)!=('3.1.4','80.9.0'):raise ValueError('PINNED_NONROOT_COMPILER_REQUIRED')
    spec=importlib.util.spec_from_file_location('hardener',ROOT/'tools/release-hardening/harden-python.py')
    hardener=importlib.util.module_from_spec(spec);spec.loader.exec_module(hardener)
    paths=sorted((ROOT/'components/tee-wallet-custody/imortal_custody').glob('*.py'))+sorted((ROOT/'components/tee-wallet-custody/tests').glob('*.py'))+[ROOT/SOURCE,ROOT/'components/model-principal-resolver/tests/test_model_principal.py',Path(__file__).resolve()]
    pins={p.relative_to(ROOT).as_posix():sha(p) for p in paths}
    ARTIFACT.mkdir(exist_ok=True);candidate=ARTIFACT/'compiled'
    if candidate.exists():raise ValueError('FRESH_COMPILED_OUTPUT_REQUIRED')
    candidate.mkdir()
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONPYCACHEPREFIX':'/tmp/imortal-model-principal-verification-cache'}
    with tempfile.TemporaryDirectory(prefix='imortal-principal-private-') as temp:
        work=Path(temp);work.chmod(0o700);source=work/'model_principal.py';source.write_bytes((ROOT/SOURCE).read_bytes())
        setup=work/'setup.py'
        setup.write_text("from setuptools import setup,Extension\nfrom Cython.Build import cythonize\nfrom Cython.Compiler import Options\nOptions.docstrings=False\n"+hardener.BUILD_EXT_PROFILE+
            "setup(name='imortal-model-principal-review',cmdclass={'build_ext':NoRuntimeSearchPathBuild},ext_modules=cythonize([Extension('imortal_model_principal',["+repr(str(source))+"],extra_compile_args=['-O2','-g0','-fvisibility=hidden'])],compiler_directives={'language_level':3,'annotation_typing':False,'binding':True,'embedsignature':False,'emit_code_comments':False}))\n")
        built=subprocess.run([sys.executable,'-B',str(setup),'build_ext','--build-lib',str(candidate),'--build-temp',str(work/'objects')],cwd=work,env=env,capture_output=True,timeout=120)
        if built.returncode:raise ValueError('PRINCIPAL_COMPILATION_FAILED')
    native=list(candidate.rglob('*.so'))
    if len(native)!=1 or list(candidate.rglob('*.py')):raise ValueError('SOURCE_FREE_CANDIDATE_REQUIRED')
    subprocess.run(['/usr/bin/strip','--strip-unneeded',str(native[0])],check=True,env=env)
    dynamic=subprocess.run(['/usr/bin/readelf','-d',str(native[0])],check=True,capture_output=True,text=True,env=env).stdout
    if '(RPATH)' in dynamic or '(RUNPATH)' in dynamic:raise ValueError('AMBIENT_NATIVE_SEARCH_PATH_FORBIDDEN')
    runs=[]
    for compiled in (False,True):
        code="import sys,unittest;from pathlib import Path;root=Path("+repr(str(ROOT))+");sys.path[:0]=[str(root/'components/tee-wallet-custody'),str(root/'components/tee-wallet-custody/tests'),str(root/'components/model-principal-resolver/tests')];"
        if not compiled:code+="import importlib.util;spec=importlib.util.spec_from_file_location('imortal_model_principal',root/"+repr(SOURCE)+");m=importlib.util.module_from_spec(spec);sys.modules['imortal_model_principal']=m;spec.loader.exec_module(m);"
        if compiled:code+="sys.path.insert(0,"+repr(str(candidate))+");"
        code+="import imortal_model_principal as m;assert str(m.__file__).endswith("+repr(native[0].suffix if compiled else '.py')+");suite=unittest.defaultTestLoader.loadTestsFromName('test_model_principal');result=unittest.TextTestRunner(verbosity=2).run(suite);assert result.testsRun==21 and not result.skipped;sys.exit(not result.wasSuccessful())"
        result=subprocess.run([sys.executable,'-B','-c',code],env=env,cwd=ROOT,capture_output=True,text=True,timeout=120)
        (ARTIFACT/('compiled-tests.txt' if compiled else 'source-tests.txt')).write_text(result.stdout+result.stderr)
        if result.returncode:raise ValueError('PRINCIPAL_RUNTIME_CHECKS_FAILED')
        runs.append(dict(compiled=compiled,passed=21,skipped=0))
    for name,pin in pins.items():
        if sha(ROOT/name)!=pin:raise ValueError('SOURCE_CHANGED')
    review=dict(scope='encrypted-session-principal-read-only-software-only',platform='linux',source_sha256=pins,runs=runs,total_checks=42,compiled_artifact={native[0].relative_to(ARTIFACT).as_posix():sha(native[0])},source_free_new_module=True,hidden_visibility=True,unneeded_symbols_removed=True,runtime_search_paths=False,full_identifier_obfuscation=False,complete_runtime_packaged=False,native_adapter_connected=False,actual_directory_accepted=False,actual_services_accepted=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (ARTIFACT/'review.json').write_text(json.dumps(review,indent=2)+'\n')
    print(json.dumps(dict(total_checks=42,skipped=0,compiled_new_module=True,production_ready=False)))

if __name__=='__main__':main()
