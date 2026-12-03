"""Execute current compiled custody checks with explicitly selected offline libraries.

Local software verification only; no hardware acceptance or release approval.
Run with CPython -I -B -S and a fresh -X pycache_prefix directory.
"""
import argparse, hashlib, importlib, json, sys, unittest
from pathlib import Path

root=Path(__file__).resolve().parents[1]
base=root/'artifacts/activation-2026-10-28/current-application-image-v1/assembled-candidate'
deps=root/'artifacts/activation-2026-10-28/current-python-dependencies-v2'
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',type=Path,default=deps/'compiled-tests.json')
output=parser.parse_args().output
assert output.is_absolute() and output.resolve()==output and output.is_relative_to(root/'artifacts') and output.parent.is_dir()
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
assert sys.pycache_prefix and not output.exists()
receipt=json.loads((deps/'runtime-result.json').read_text())
inventory=json.loads((base/'inventory.json').read_text())
def verify(folder,pins):
    for name,pin in pins.items():
        path=folder/name
        assert path.resolve()==path and path.is_relative_to(folder) and path.is_file() and path.stat().st_nlink==1
        assert hashlib.sha256(path.read_bytes()).hexdigest()==pin
verify(deps,receipt['installed_files']);verify(base,inventory['artifacts']);verify(root,inventory['sources'])
sys.path[:0]=[str(base),str(deps/'site-packages'),str(root/'components/tee-wallet-custody/tests')]
for name in ('asn1crypto','cffi','cryptography','idna','pycparser','pkcs11','_cffi_backend','pkcs11._pkcs11'):
    module=importlib.import_module(name)
    assert Path(module.__file__).is_relative_to(deps/'site-packages')
for path in (base/'imortal_custody').glob('*.so'):
    name=path.name.split('.')[0]
    importlib.import_module('imortal_custody' if name=='__init__' else 'imortal_custody.'+name)
names=['native_uniswap_runtime','native_tls_handoff','native_uniswap_admission','native_uniswap_factory','native_uniswap_worker','client_release','release_status','snp_runtime','channel_status_service','google_hsm','channel_status_tls','channel_status_publisher','channel_status_provenance','channel_status_key_authority']
result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromNames(['test_'+n for n in names]))
loaded={n:str(m.__file__) for n,m in sys.modules.items() if (n=='imortal_custody' or n.startswith('imortal_custody.')) and hasattr(m,'__file__')}
compiled=all(p.endswith('.so') and Path(p).is_relative_to(base) for p in loaded.values())
verify(deps,receipt['installed_files']);verify(base,inventory['artifacts']);verify(root,inventory['sources'])
report=dict(scope='isolated-offline-library-and-compiled-custody-software-checks',python_executable=sys.executable,python_prefix=sys.prefix,tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),all_custody_compiled=compiled,loaded_custody_modules=len(loaded),dependencies_from_selected_tree=True,production_ready=False,live_signing_enabled=False,hardware_acceptance=False)
output.write_text(json.dumps(report,indent=2)+'\n')
sys.exit(0 if result.wasSuccessful() and not result.skipped and compiled else 1)
