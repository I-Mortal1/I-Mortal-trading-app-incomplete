"""Compile native handoff, admission, factory and worker for private tests.

Not a complete deployable custody image or identifier-obfuscation certification.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import argparse

root=Path(__file__).resolve().parents[1]
source=root/'components/tee-wallet-custody/imortal_custody'
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',type=Path,default=root/'artifacts/activation-2026-10-28/native-admission-compiled-v1')
output=parser.parse_args().output.absolute()
if output.parent.resolve()!=output.parent or root/'artifacts' not in output.parents:raise SystemExit('CANONICAL_WORKSPACE_ARTIFACT_PATH_REQUIRED')
if output.exists():raise SystemExit('FRESH_CANDIDATE_REQUIRED')
import Cython,setuptools
if (Cython.__version__,setuptools.__version__)!=('3.1.4','80.9.0'):raise SystemExit('PINNED_COMPILER_REQUIRED')
spec=importlib.util.spec_from_file_location('python_hardening',root/'tools/release-hardening/harden-python.py')
hardening=importlib.util.module_from_spec(spec);spec.loader.exec_module(hardening)
names=('native_tls_handoff','native_uniswap_admission','native_uniswap_factory','native_uniswap_worker')
pins={name:hashlib.sha256((source/(name+'.py')).read_bytes()).hexdigest() for name in names}
for name in names:
    path=source/(name+'.py')
    if path.resolve()!=path or path.is_symlink() or path.stat().st_nlink!=1:raise SystemExit('REGULAR_SOURCE_REQUIRED')
    hardening._material.assert_public_content(path.name,path.read_bytes())
output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-native-admission-private-',dir='/var/tmp') as temporary:
    work=Path(temporary);assembly=work/'assembly';package=assembly/'imortal_custody'
    shutil.copytree(source,package,ignore=shutil.ignore_patterns('__pycache__'))
    if any(hashlib.sha256((package/(name+'.py')).read_bytes()).hexdigest()!=pins[name] for name in names):raise SystemExit('SOURCE_SNAPSHOT_CHANGED')
    entries=[('imortal_custody.'+name,str(package/(name+'.py'))) for name in names]
    setup=work/'compile.py'
    setup.write_text('from setuptools import setup, Extension\nfrom Cython.Build import cythonize\nfrom Cython.Compiler import Options\nOptions.docstrings=False\n'+hardening.BUILD_EXT_PROFILE+
        '\nsetup(name="imortal-native-admission-candidate",cmdclass={"build_ext":NoRuntimeSearchPathBuild},ext_modules=cythonize([Extension(n,[p],extra_compile_args=["-O2","-g0","-fvisibility=hidden"]) for n,p in '+repr(entries)+'],compiler_directives={"language_level":3,"annotation_typing":False,"binding":True,"embedsignature":False,"emit_code_comments":False}))\n')
    with (output/'build.log').open('w') as log:
        subprocess.run([sys.executable,str(setup),'build_ext','--build-lib',str(assembly),'--build-temp',str(work/'objects')],cwd=work,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=120)
    compiled=[]
    for name in names:
        artifacts=list(package.glob(name+'.*.so'))
        if len(artifacts)!=1:raise SystemExit('COMPILED_MODULE_MISSING')
        artifact=artifacts[0]
        subprocess.run(['/usr/bin/strip','--strip-unneeded',str(artifact)],check=True)
        dynamic=subprocess.run(['/usr/bin/readelf','-d',str(artifact)],capture_output=True,text=True,check=True).stdout
        if '(RPATH)' in dynamic or '(RUNPATH)' in dynamic:raise SystemExit('UNAPPROVED_LIBRARY_PATH')
        (package/(name+'.py')).unlink() # Verified private copy, never project source.
        shutil.copy2(artifact,output/artifact.name);compiled.append(artifact.name)
    env=dict(os.environ,PYTHONPATH=str(assembly)+':'+str(root/'components/tee-wallet-custody/tests'))
    probe='import importlib;modules=[importlib.import_module("imortal_custody."+n) for n in '+repr(names)+'];assert all(m.__file__.endswith(".so") for m in modules)'
    subprocess.run([sys.executable,'-c',probe],env=env,cwd=work,check=True)
    with (output/'tests.log').open('w') as log:
        result=subprocess.run([sys.executable,'-m','unittest','-v','test_native_uniswap_admission','test_native_tls_handoff','test_native_uniswap_factory','test_native_uniswap_worker'],env=env,cwd=work,stdout=log,stderr=subprocess.STDOUT,timeout=60)
    if result.returncode:raise SystemExit('COMPILED_NATIVE_ADMISSION_CHECKS_FAILED')
    if any(hashlib.sha256((source/(name+'.py')).read_bytes()).hexdigest()!=pins[name] for name in names):raise SystemExit('SOURCE_CHANGED')
    report=dict(scope='partial-compiled-native-admission-software-candidate',source_sha256=pins,
        compiled_sha256={name:hashlib.sha256((output/name).read_bytes()).hexdigest() for name in compiled},
        compiler_python=sys.version,cython=Cython.__version__,setuptools=setuptools.__version__,
        compiled_modules_probed=True,tests_passed=True,source_dependency_assembly_private=True,
        full_runtime_compiled=False,full_identifier_obfuscation=False,hardware_acceptance=False,
        native_uniswap_factory_source_integrated=True,native_uniswap_dispatch_source_integrated=True,
        production_factory_installed=False,production_ready=False,live_signing_enabled=False)
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
