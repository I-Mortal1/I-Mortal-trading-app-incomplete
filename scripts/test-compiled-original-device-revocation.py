#!/usr/bin/env python3
"""Pinned compiled account membership revocation checks; never activates access."""
import argparse,hashlib,importlib,importlib.machinery,importlib.util,json,re,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','report'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--inventory-sha',required=True);a=parser.parse_args()
    for path in (a.candidate,a.report):
        if not path.is_absolute() or path.resolve()!=path or not path.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_REQUIRED')
    if a.report.exists() or a.report.is_relative_to(a.candidate):raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    p=ROOT/'deployment/registration-core/immutable-worker/build-account-access-candidate.py'
    spec=importlib.util.spec_from_file_location('revocation_candidate',p);builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
    sha=lambda raw:hashlib.sha256(raw).hexdigest()
    original=builder.mail.snapshot(a.candidate,a.inventory_sha)
    inventory=json.loads(builder.worker.regular(a.candidate/'inventory.json'),object_pairs_hook=builder.mail.unique_object,parse_constant=builder.mail.invalid_constant)
    checks={}
    for name,pin in inventory['sources'].items():
        if name!='components/linux-device-host/host.py' and not re.fullmatch(r'components/tee-wallet-custody/imortal_custody/[a-z_][a-z0-9_]*\.py',name):raise ValueError('PUBLIC_CORE_SOURCE_REQUIRED')
        if sha(builder.worker.regular(ROOT/name))!=pin:raise ValueError('CURRENT_CORE_SOURCE_REQUIRED')
        checks[ROOT/name]=pin
    inputs=[Path(__file__),ROOT/'components/account-recovery-tests/test_original_device_revocation.py',p]
    inputs+=list((ROOT/'components/tee-wallet-custody/tests').glob('*.py'))
    inputs+=[p.parent/name for name in ('build-mail-candidate.py','build-candidate.py','prepare-python-runtime.py')]
    for path in inputs:checks[path]=sha(builder.worker.regular(path))
    def unchanged():
        if builder.mail.snapshot(a.candidate,a.inventory_sha)!=original:raise ValueError('CANDIDATE_CHANGED')
        for path,pin in checks.items():
            if sha(builder.worker.regular(path))!=pin:raise ValueError('INPUT_CHANGED')
    unchanged();sys.path.insert(0,str(a.candidate))
    for name in inventory['artifacts']:
        path=Path(name);module='imortal_host' if path.parent==Path('.') else 'imortal_custody' if path.name.startswith('__init__.') else 'imortal_custody.'+path.name.split('.')[0]
        importlib.import_module(module)
    def origins():
        for name,module in list(sys.modules.items()):
            if name=='imortal_host' or name=='imortal_custody' or name.startswith('imortal_custody.'):
                if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(a.candidate):raise ValueError('COMPILED_CORE_REQUIRED')
    origins();sys.path[:0]=[str(ROOT/'components/account-recovery-tests'),str(ROOT/'components/tee-wallet-custody/tests')]
    suite=unittest.defaultTestLoader.loadTestsFromName('test_original_device_revocation')
    if suite.countTestCases()!=2:raise ValueError('EXACT_REVOCATION_CASES_REQUIRED')
    result=unittest.TextTestRunner(verbosity=2).run(suite);unchanged();origins()
    passed=result.wasSuccessful() and result.testsRun==2 and not result.skipped and not result.expectedFailures
    report=dict(scope='compiled-account-original-device-revocation-software-only',passed=passed,tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),expected_failures=len(result.expectedFailures),inventory_sha256=a.inventory_sha,input_sha256={str(p.relative_to(ROOT)):pin for p,pin in checks.items()},compiled_modules=len(inventory['artifacts']),source_fallback=False,hardware_attestation_verified=False,all_platform_device_acceptance=False,full_identifier_obfuscation=False,production_ready=False,account_recovery_activated=False,wallet_recovery_activated=False,live_signing_enabled=False)
    with a.report.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    return 0 if passed else 1

if __name__=='__main__':raise SystemExit(main())
