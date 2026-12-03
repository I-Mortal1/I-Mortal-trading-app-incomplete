#!/usr/bin/env python3
"""Pinned compiled grant issuer checks; never approves or enables deployment."""
import argparse,hashlib,importlib,importlib.machinery,importlib.util,json
from pathlib import Path
import re
import sys
import unittest
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','consumer','core','report'):parser.add_argument('--'+name,type=Path,required=True)
    for name in ('inventory-sha','consumer-inventory-sha','core-inventory-sha'):parser.add_argument('--'+name,required=True)
    a=parser.parse_args()
    for path in (a.candidate,a.consumer,a.core,a.report):
        if not path.is_absolute() or path.resolve()!=path or not path.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_REQUIRED')
    if a.report.exists() or any(a.report.is_relative_to(path) for path in (a.candidate,a.consumer,a.core)):raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    builder=load('grant_candidate_inputs',ROOT/'deployment/registration-core/immutable-worker/build-account-access-candidate.py')
    checks={};sha=lambda raw:hashlib.sha256(raw).hexdigest()
    source=ROOT/'components/protected-account-recovery/recovery_grant_issuer.py'
    artifact='recovery_grant_issuer.cpython-312-x86_64-linux-gnu.so'
    def issuer_snapshot():
        raw=builder.worker.regular(a.candidate/'inventory.json')
        if sha(raw)!=a.inventory_sha:raise ValueError('PINNED_ISSUER_INVENTORY_REQUIRED')
        row=json.loads(raw,object_pairs_hook=builder.mail.unique_object,parse_constant=builder.mail.invalid_constant)
        if row.get('soabi')!='cpython-312-x86_64-linux-gnu' or row.get('artifact')!=artifact or row.get('cython')!='3.1.4' or row.get('setuptools')!='80.9.0':raise ValueError('PINNED_ISSUER_BUILD_REQUIRED')
        for flag in ('source_free','docstrings_removed','hidden_native_visibility'):
            if row.get(flag) is not True:raise ValueError('HARDENED_ISSUER_REQUIRED')
        for flag in ('full_identifier_obfuscation','transformed_tests_accepted','integrated_with_production_host','hardware_attestation_verified','release_approved','production_ready','registration_activated','live_signing_enabled'):
            if row.get(flag) is not False:raise ValueError('UNAPPROVED_CANDIDATE_REQUIRED')
        paths={p.name for p in a.candidate.iterdir()}
        if paths!={'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt',artifact}:raise ValueError('EXACT_ISSUER_TREE_REQUIRED')
        files={name:builder.worker.regular(a.candidate/name) for name in paths}
        if not files[artifact].startswith(b'\x7fELF') or sha(files[artifact])!=row.get('artifact_sha256') or sha(builder.worker.regular(source))!=row.get('source_sha256'):raise ValueError('CURRENT_ISSUER_BYTES_REQUIRED')
        return files
    issuer=issuer_snapshot();consumer=builder.service_snapshot(ROOT,'recovery-authorization',a.consumer,a.consumer_inventory_sha)
    core=builder.mail.snapshot(a.core,a.core_inventory_sha)
    core_inventory=json.loads((a.core/'inventory.json').read_bytes())
    for name,pin in core_inventory['sources'].items():
        if name!='components/linux-device-host/host.py' and not re.fullmatch(r'components/tee-wallet-custody/imortal_custody/[a-z_][a-z0-9_]*\.py',name):raise ValueError('PUBLIC_CORE_INPUT_REQUIRED')
        checks[ROOT/name]=pin
    dependencies=[source,ROOT/'components/protected-account-recovery/recovery_authorization.py',
        ROOT/'components/protected-account-recovery/test_grant_issuer.py',ROOT/'components/protected-account-recovery/build_candidate.py',Path(__file__).resolve()]
    dependencies+=list((ROOT/'components/tee-wallet-custody/tests').glob('*.py'))
    dependencies+=[ROOT/'deployment/registration-core/immutable-worker'/name for name in (
        'build-account-access-candidate.py','build-mail-candidate.py','build-candidate.py','prepare-python-runtime.py')]
    for path in dependencies:checks[path]=sha(builder.worker.regular(path))
    def unchanged():
        if issuer_snapshot()!=issuer or builder.service_snapshot(ROOT,'recovery-authorization',a.consumer,a.consumer_inventory_sha)!=consumer or builder.mail.snapshot(a.core,a.core_inventory_sha)!=core:raise ValueError('CANDIDATE_CHANGED')
        for path,pin in checks.items():
            if sha(builder.worker.regular(path))!=pin:raise ValueError('SOURCE_OR_TEST_CHANGED')
    unchanged();sys.path[:0]=[str(a.candidate),str(a.consumer),str(a.core),str(source.parent)]
    for name in core_inventory['artifacts']:
        path=Path(name);module='imortal_host' if path.parent==Path('.') else 'imortal_custody' if path.name.startswith('__init__.') else 'imortal_custody.'+path.name.split('.')[0]
        importlib.import_module(module)
    import recovery_authorization,recovery_grant_issuer
    def origins():
        for name,module in list(sys.modules.items()):
            expected=None
            if name=='recovery_grant_issuer':expected=a.candidate/artifact
            elif name=='recovery_authorization':expected=a.consumer/'recovery_authorization.cpython-312-x86_64-linux-gnu.so'
            elif name=='imortal_host' or name=='imortal_custody' or name.startswith('imortal_custody.'):
                if not Path(module.__file__).resolve().is_relative_to(a.core):raise ValueError('CORE_ORIGIN_CHANGED')
                expected=Path(module.__file__).resolve()
            if expected is not None and (not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or Path(module.__file__).resolve()!=expected):raise ValueError('COMPILED_ORIGIN_REQUIRED')
    origins();suite=unittest.defaultTestLoader.loadTestsFromName('test_grant_issuer')
    if suite.countTestCases()!=42:raise ValueError('EXACT_ISSUER_TEST_COUNT_REQUIRED')
    result=unittest.TextTestRunner(verbosity=2).run(suite);unchanged();origins()
    passed=result.wasSuccessful() and result.testsRun==42 and not result.skipped and not result.expectedFailures
    report=dict(scope='compiled-root-authorized-recovery-grant-issuer-software-only',passed=passed,expected_tests=42,tests_run=result.testsRun,
        failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),expected_failures=len(result.expectedFailures),
        inventory_sha256=a.inventory_sha,consumer_inventory_sha256=a.consumer_inventory_sha,core_inventory_sha256=a.core_inventory_sha,
        input_source_sha256={str(path.relative_to(ROOT)):pin for path,pin in checks.items()},compiled_core_modules=len(core_inventory['artifacts']),
        source_fallback=False,private_signing_key_received=False,issuer_deployed=False,actual_email_proof_issuer_accepted=False,
        full_identifier_obfuscation=False,hardware_attestation_verified=False,release_approved=False,production_ready=False,
        registration_activated=False,recovery_activated=False,live_signing_enabled=False)
    with a.report.open('x') as f:json.dump(report,f,indent=2)
    return 0 if passed else 1

if __name__=='__main__':raise SystemExit(main())
