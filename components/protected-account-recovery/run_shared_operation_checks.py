#!/usr/bin/env python3
"""Closed, pinned compiled original-operation persistence composition checks. Synthetic providers; never deploys."""
import hashlib,json,sys,unittest
from pathlib import Path
from importlib.machinery import ExtensionFileLoader
ROOT=Path(__file__).resolve().parents[2]

def main():
    report=ROOT/'artifacts/shared-recovery-operations-2026-10-22/final-acceptance.json'
    if report.exists():raise ValueError('FRESH_ACCEPTANCE_REPORT_REQUIRED')
    observed={}
    def read(p):
        if p.resolve()!=p or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>32*1024*1024:raise ValueError('REGULAR_BOUNDED_CANONICAL_FILE_REQUIRED')
        data=p.read_bytes();observed[str(p.relative_to(ROOT))]=hashlib.sha256(data).hexdigest();return data
    def checked(p,expected):
        if hashlib.sha256(read(p)).hexdigest()!=expected:raise ValueError('EXACT_HASH_REQUIRED')
    candidates={
        'shared_recovery_operations':ROOT/'artifacts/shared-recovery-operations-2026-10-22/compiled-final',
        'shared_recovery_commit':ROOT/'artifacts/shared-recovery-commit-2026-10-22/compiled-final',
        'shared_recovery_store':ROOT/'artifacts/shared-recovery-store-2026-10-21/compiled-final',
        'shared_recovery_issuer':ROOT/'artifacts/shared-recovery-operations-2026-10-22/issuer-compiled-final',
        'shared_recovery_authorization':ROOT/'artifacts/shared-recovery-authorization-2026-10-21/compiled-final',
        'shared_recovery_hsm':ROOT/'artifacts/shared-recovery-hsm-2026-10-21/candidate'}
    abi=None
    for name,folder in candidates.items():
        inv=json.loads(read(folder/'inventory.json'));scope=name.replace('_','-')+'-compiled-software-candidate-not-release'
        if inv.get('scope')!=scope or inv.get('cython')!='3.1.4' or inv.get('setuptools')!='80.9.0':raise ValueError('PINNED_PROFILE_REQUIRED')
        if abi is None:abi=inv['soabi']
        if inv.get('soabi')!=abi or inv.get('artifact')!=name+'.'+abi+'.so':raise ValueError('EXACT_ABI_REQUIRED')
        for flag in ('release_approved','production_ready','registration_activated','live_signing_enabled','hardware_attestation_verified','full_identifier_obfuscation','integrated_with_production_host'):
            if inv.get(flag) is not False:raise ValueError('UNAPPROVED_CANDIDATE_REQUIRED')
        for flag in ('source_free','docstrings_removed','hidden_native_visibility'):
            if inv.get(flag) is not True:raise ValueError('HARDENED_CANDIDATE_REQUIRED')
        checked(folder/inv['artifact'],inv['artifact_sha256']);checked(ROOT/'components/protected-account-recovery'/str(name+'.py'),inv['source_sha256'])
        if {str(p.relative_to(folder)) for p in folder.rglob('*') if p.is_file()}!={inv['artifact'],'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'}:raise ValueError('CLOSED_CANDIDATE_REQUIRED')
    core=ROOT/'artifacts/email-code-lifetime-2026-10-21/compiled-core';ci=json.loads(read(core/'inventory.json'))
    if ci.get('scope')!='compiled-python-software-candidate-only' or ci.get('profile')!='all' or ci.get('soabi')!=abi or ci.get('cython')!='3.1.4' or ci.get('setuptools')!='80.9.0':raise ValueError('MATCHING_CORE_REQUIRED')
    for flag in ('release_approved','hardware_attestation_verified','production_ready','live_signing_enabled','full_identifier_obfuscation'):
        if ci.get(flag) is not False:raise ValueError('UNAPPROVED_CORE_REQUIRED')
    for key in ('sources','artifacts'):
        entries=ci.get(key)
        if type(entries) is not dict or not entries:raise ValueError('CORE_INVENTORY_REQUIRED')
        for name,expected in entries.items():
            if type(name) is not str or Path(name).is_absolute() or '..' in Path(name).parts:raise ValueError('SAFE_RELATIVE_PATH_REQUIRED')
            if key=='artifacts' and not name.endswith('.so'):raise ValueError('SOURCE_FREE_CORE_REQUIRED')
            checked((ROOT if key=='sources' else core)/name,expected)
    current={str(p.relative_to(ROOT)) for p in (ROOT/'components/tee-wallet-custody/imortal_custody').glob('*.py')}|{'components/linux-device-host/host.py'}
    if set(ci['sources'])!=current or {str(p.relative_to(core)) for p in core.rglob('*') if p.is_file()}!=set(ci['artifacts'])|{'inventory.json'}:raise ValueError('COMPLETE_CLOSED_CORE_REQUIRED')
    sys.path[:0]=[*(str(v) for v in candidates.values()),str(core),str(ROOT/'components/protected-account-recovery'),str(ROOT/'components/tee-wallet-custody/tests')]
    suite=unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromName('test_shared_recovery_operations.SharedOperationTests'),unittest.defaultTestLoader.loadTestsFromName('test_shared_recovery_issuer.SharedIssuerTests')])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    for name,module in tuple(sys.modules.items()):
        if name in candidates or name=='imortal_custody' or name.startswith('imortal_custody.'):
            if not isinstance(module.__loader__,ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(candidates.get(name,core)):raise ValueError('COMPILED_ONLY_LOADER_REQUIRED')
    for name in ('test_shared_recovery_operations.py','test_shared_recovery_commit.py','test_shared_recovery_store.py','test_shared_recovery_issuer.py','test_shared_recovery_authorization.py','run_shared_operation_checks.py'):read(ROOT/'components/protected-account-recovery'/name)
    passed=result.wasSuccessful() and result.testsRun==62 and not result.skipped and not result.expectedFailures
    output=dict(scope='compiled-shared-recovery-operation-persistence-software-composition',passed=passed,tests_run=result.testsRun,source_fallback=False,full_identifier_obfuscation=False,hardware_attestation_verified=False,production_ready=False,live_signing_enabled=False,registration_activated=False,physical_device_acceptance=False,sha256=observed)
    report.write_text(json.dumps(output,indent=2)+'\n');return 0 if passed else 1
if __name__=='__main__':raise SystemExit(main())
