"""Verify and exercise a complete compiled Python-subsystem candidate, offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import tempfile

root=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--candidate',type=Path,required=True)
parser.add_argument('--output',type=Path,required=True)
parser.add_argument('--node-platform-module',type=Path)
args=parser.parse_args();candidate=args.candidate.absolute();output=args.output.absolute()
node_module=args.node_platform_module.absolute() if args.node_platform_module else root/'components/local-trading-agent/src/platform-dex-connections.mjs'
if (node_module.resolve()!=node_module or not node_module.is_relative_to(root) or node_module.suffix!='.mjs'
        or not node_module.is_file() or node_module.stat().st_nlink!=1):raise SystemExit('CANONICAL_WORKSPACE_NODE_MODULE_REQUIRED')
node_hash=hashlib.sha256(node_module.read_bytes()).hexdigest()
if candidate.resolve()!=candidate or output.parent.resolve()!=output.parent or root/'artifacts' not in output.parents or output.exists():
    raise SystemExit('CANONICAL_CANDIDATE_AND_FRESH_ARTIFACT_REQUIRED')
inventory=json.loads((candidate/'inventory.json').read_text())
if inventory.get('soabi')!=sysconfig.get_config_var('SOABI') or inventory.get('production_ready') is not False:raise SystemExit('UNAPPROVED_COMPILER_ABI_OR_PROFILE')
expected={p.relative_to(root).as_posix() for p in (root/'components/tee-wallet-custody/imortal_custody').glob('*.py')}
expected.add('components/linux-device-host/host.py')
if set(inventory['sources'])!=expected:raise SystemExit('FULL_SOURCE_SET_NOT_PRESENT')
def verify():
    for name,sha in inventory['sources'].items():
        path=root/name
        if path.resolve()!=path or path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=sha:raise SystemExit('SOURCE_DRIFT')
    for name,sha in inventory['artifacts'].items():
        path=candidate/name
        if not path.is_relative_to(candidate) or path.resolve()!=path or path.is_symlink() or path.suffix!='.so' or hashlib.sha256(path.read_bytes()).hexdigest()!=sha:raise SystemExit('COMPILED_ARTIFACT_DRIFT')
verify();output.mkdir(mode=0o700)
script='''import json,sys,unittest
from pathlib import Path
candidate=Path(sys.argv[1]).resolve()
names=['test_platform_dex_bindings','test_trading_operations','test_trading_gateway','test_trading_gateway_tls','test_native_uniswap_worker','test_native_uniswap_factory','test_native_uniswap_admission','test_native_tls_handoff','test_uniswap_input_receiver','test_uniswap_input_factory','test_uniswap_enrollment_authority','test_uniswap_enrollment']
names += ['test_custody', 'test_operational_safety', 'test_transaction_inspection']
names += ['test_connection_inspection', 'test_inspection_worker', 'test_model_inspection_port', 'test_custody_policy', 'test_https_egress', 'test_uniswap_registry', 'test_kraken_workflow']
names += ['test_google_hsm']
names += ['test_uniswap_egress','test_uniswap_quote_rpc','test_uniswap_protected_path','test_host']
suite=unittest.defaultTestLoader.loadTestsFromNames(names)
result=unittest.TextTestRunner(verbosity=2).run(suite)
modules={name:m.__file__ for name,m in list(sys.modules.items()) if (name=='imortal_custody' or name.startswith('imortal_custody.')) and getattr(m,'__file__',None)}
assert modules and all(Path(path).resolve().is_relative_to(candidate) and path.endswith('.so') for path in modules.values())
report=dict(tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),compiled_modules_loaded=sorted(modules),all_loaded_custody_modules_compiled=True)
Path(sys.argv[2]).write_text(json.dumps(report,indent=2)+'\\n')
sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
'''
env={k:v for k,v in os.environ.items() if k not in ('PYTHONPATH','PYTHONHOME','PYTHONINSPECT','PYTHONSTARTUP')}
env['PYTHONPATH']=str(candidate)+':'+str(root/'components/tee-wallet-custody/tests')+':'+str(root/'components/linux-device-host');env['PYTHONNOUSERSITE']='1'
env['IMORTAL_COMPILED_HOST']=str(candidate/next(name for name in inventory['artifacts'] if name.startswith('imortal_host.')))
env['IMORTAL_PLATFORM_DEX_NODE_MODULE']=str(node_module)
with tempfile.TemporaryDirectory(prefix='imortal-full-custody-tests-',dir='/var/tmp') as work:
    with (output/'tests.log').open('w') as log:
        result=subprocess.run([sys.executable,'-c',script,str(candidate),str(output/'tests.json')],cwd=work,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=120)
if result.returncode:raise SystemExit('FULL_COMPILED_CUSTODY_CHECKS_FAILED')
verify()
if hashlib.sha256(node_module.read_bytes()).hexdigest()!=node_hash:raise SystemExit('NODE_INTEROP_SOURCE_DRIFT')
distribution=output/'candidate'
shutil.copytree(candidate,distribution)
for name,sha in inventory['artifacts'].items():
    if hashlib.sha256((distribution/name).read_bytes()).hexdigest()!=sha:raise SystemExit('CANDIDATE_COPY_DRIFT')
report=dict(scope='complete-first-party-python-subsystem-candidate-not-complete-runtime',
    compiled_extensions=len(inventory['artifacts']),verified_source_files=len(expected),tests=json.loads((output/'tests.json').read_text()),
    source_hashes=inventory['sources'],artifact_hashes=inventory['artifacts'],
    node_interop_module=node_module.relative_to(root).as_posix(),node_interop_module_sha256=node_hash,
    dependency_image_verified=False,immutable_vm_measurements_approved=False,production_installed=False,
    hardware_acceptance=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
(output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({k:report[k] for k in ('scope','compiled_extensions','verified_source_files','tests','production_ready','live_signing_enabled')},indent=2))
