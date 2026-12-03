"""Incremental compiled-runtime software acceptance; no deployment or key input."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

root=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--base',type=Path,required=True)
parser.add_argument('--output',type=Path,required=True)
parser.add_argument('--module',choices=['native_uniswap_runtime','channel_status_service','channel_status_tls','channel_status_publisher','channel_status_provenance','channel_status_key_authority'],default='native_uniswap_runtime')
parser.add_argument('--rebuild',choices=['channel_status_publisher'],action='append',default=[])
args=parser.parse_args();base=args.base.absolute();output=args.output.absolute()
for path in (base,output):
    if path.resolve()!=path or not path.is_relative_to(root/'artifacts'):raise SystemExit('CANONICAL_ARTIFACT_PATH_REQUIRED')
if output.exists() or output.is_relative_to(base) or base.is_relative_to(output):raise SystemExit('FRESH_SEPARATE_OUTPUT_REQUIRED')
receipt=json.loads((base/'verification.json').read_text())
pins=receipt['source_hashes'];artifacts=receipt['artifact_hashes']
def sha(path):
    if path.resolve()!=path or path.is_symlink() or not path.is_file() or path.stat().st_nlink!=1:raise RuntimeError('REGULAR_INPUT_REQUIRED')
    return hashlib.sha256(path.read_bytes()).hexdigest()
source=root/'components/tee-wallet-custody/imortal_custody'/(args.module+'.py')
if source.relative_to(root).as_posix() in pins:raise SystemExit('INCREMENTAL_BASE_MUST_PRECEDE_NEW_MODULE')
selected={args.module:source}
for name in args.rebuild:
    path=root/'components/tee-wallet-custody/imortal_custody'/(name+'.py')
    if name in selected or path.relative_to(root).as_posix() not in pins:raise SystemExit('EXPLICIT_REBUILD_BASE_REQUIRED')
    selected[name]=path
source_pins={path.relative_to(root).as_posix():sha(path) for path in selected.values()}
def baseline():
    for name,value in pins.items():
        if not (root/name).is_relative_to(root/'components') or sha(root/name)!=source_pins.get(name,value):raise RuntimeError('BASE_SOURCE_DRIFT')
    for name,value in artifacts.items():
        if not (base/'candidate'/name).is_relative_to(base/'candidate') or sha(base/'candidate'/name)!=value:raise RuntimeError('BASE_ARTIFACT_DRIFT')
baseline()
spec=importlib.util.spec_from_file_location('hardening',root/'tools/release-hardening/harden-python.py')
hardening=importlib.util.module_from_spec(spec);spec.loader.exec_module(hardening)
import Cython,setuptools
if (Cython.__version__,setuptools.__version__)!=('3.1.4','80.9.0'):raise SystemExit('PINNED_COMPILER_REQUIRED')
for path in selected.values():hardening._material.assert_public_content(path.name,path.read_bytes())
output.mkdir(mode=0o700)
work=Path(tempfile.mkdtemp(prefix='imortal-native-enrollment-',dir='/var/tmp'))
candidate=output/'candidate';candidate.mkdir(mode=0o700)
report=dict(scope='incremental-first-party-compiled-native-enrollment-software-only',accepted=False,
    production_ready=False,live_signing_enabled=False,hardware_acceptance=False,
    full_identifier_obfuscation=False,dependency_image_verified=False,private_build_work=str(work))
try:
    excluded={name for name in artifacts if any(name.startswith('imortal_custody/'+module+'.') for module in args.rebuild)}
    if len(excluded)!=len(args.rebuild):raise RuntimeError('EXACT_REBUILT_ARTIFACTS_REQUIRED')
    for name in set(artifacts)-excluded:
        target=candidate/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(base/'candidate'/name,target)
    snapshots={}
    for module,path in selected.items():
        snapshot=work/path.name;snapshot.write_bytes(path.read_bytes());snapshots[module]=snapshot
    entries=[('imortal_custody.'+module,str(path)) for module,path in snapshots.items()]
    setup=work/'setup.py'
    setup.write_text('from setuptools import setup,Extension\nfrom Cython.Build import cythonize\n'
        'from Cython.Compiler import Options\nOptions.docstrings=False\n'+hardening.BUILD_EXT_PROFILE+
        '\nsetup(name="imortal-native-enrollment",cmdclass={"build_ext":NoRuntimeSearchPathBuild},ext_modules=cythonize([Extension(name,[path],extra_compile_args=["-O2","-g0","-fvisibility=hidden"]) for name,path in '+repr(entries)+'],compiler_directives={"language_level":3,"annotation_typing":False,"binding":True,"embedsignature":False,"emit_code_comments":False}))\n')
    with (output/'compile.log').open('w') as log:
        subprocess.run([sys.executable,setup,'build_ext','--build-lib',candidate,'--build-temp',work/'objects'],cwd=work,stdout=log,stderr=subprocess.STDOUT,timeout=240,check=True)
    rebuilt={}
    for module in selected:
        extension=list((candidate/'imortal_custody').glob(module+'.*.so'))
        if len(extension)!=1:raise RuntimeError('COMPILED_RUNTIME_REQUIRED')
        subprocess.run(['strip','--strip-unneeded',extension[0]],check=True)
        dynamic=subprocess.run(['readelf','-d',extension[0]],capture_output=True,text=True,check=True).stdout
        if '(RPATH)' in dynamic or '(RUNPATH)' in dynamic:raise RuntimeError('UNAPPROVED_LOADER_PATH')
        rebuilt[extension[0].relative_to(candidate).as_posix()]=sha(extension[0])
    runner=work/'checks.py'
    runner.write_text('''import importlib,json,sys,unittest
from pathlib import Path
base=Path(sys.argv[1]);destination=Path(sys.argv[2])
for file in (base/'imortal_custody').glob('*.so'):
    name=file.name.split('.')[0]
    importlib.import_module('imortal_custody' if name=='__init__' else 'imortal_custody.'+name)
names=['test_native_uniswap_runtime','test_native_tls_handoff','test_native_uniswap_admission','test_native_uniswap_factory','test_native_uniswap_worker','test_client_release','test_release_status','test_snp_runtime']
if sys.argv[3]!='native_uniswap_runtime':names+=['test_channel_status_service','test_google_hsm']
if sys.argv[3] in ('channel_status_tls','channel_status_publisher','channel_status_provenance','channel_status_key_authority'):names+=['test_channel_status_tls']
if sys.argv[3] in ('channel_status_publisher','channel_status_provenance','channel_status_key_authority'):names+=['test_channel_status_publisher']
if sys.argv[3] in ('channel_status_provenance','channel_status_key_authority'):names+=['test_channel_status_provenance']
if sys.argv[3]=='channel_status_key_authority':names+=['test_channel_status_key_authority']
suite=unittest.defaultTestLoader.loadTestsFromNames(names)
result=unittest.TextTestRunner(verbosity=2).run(suite)
loaded={name:str(module.__file__) for name,module in sys.modules.items() if (name=='imortal_custody' or name.startswith('imortal_custody.')) and hasattr(module,'__file__')}
compiled=all(path.endswith('.so') and Path(path).is_relative_to(base) for path in loaded.values())
data=dict(tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),all_loaded_custody_modules_compiled=compiled,loaded_modules=len(loaded))
destination.write_text(json.dumps(data,indent=2)+'\\n')
sys.exit(0 if result.wasSuccessful() and not result.skipped and compiled else 1)
''')
    env=dict(os.environ,PYTHONPATH=str(candidate)+':'+str(root/'components/tee-wallet-custody/tests'))
    with (output/'tests.log').open('w') as log:
        result=subprocess.run([sys.executable,runner,candidate,output/'tests.json',args.module],cwd=work,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=120)
    if result.returncode:raise RuntimeError('COMPILED_NATIVE_RUNTIME_TESTS_FAILED')
    baseline()
    for module,path in selected.items():
        if sha(path)!=source_pins[path.relative_to(root).as_posix()] or sha(snapshots[module])!=source_pins[path.relative_to(root).as_posix()]:raise RuntimeError('NEW_RUNTIME_SOURCE_DRIFT')
    hashes={p.relative_to(candidate).as_posix():sha(p) for p in candidate.rglob('*.so')}
    expected={**artifacts,**rebuilt}
    if hashes!=expected or any(candidate.rglob('*.py')):raise RuntimeError('COMPILED_ASSEMBLY_MISMATCH')
    report.update(accepted=True,base=str(base.relative_to(root)),compiled_extensions=len(hashes),
        source_hashes={**pins,**source_pins},artifact_hashes=hashes,
        tests=json.loads((output/'tests.json').read_text()),reused_extensions=len(artifacts)-len(excluded),
        new_extensions=1,rebuilt_extensions=len(excluded),new_module=args.module)
finally:
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({key:report[key] for key in ('accepted','production_ready','live_signing_enabled')}))
