#!/usr/bin/env python3
"""Verify exact compiled adapter/core artifacts and run synthetic tests; no activation."""
import hashlib,json,sys,unittest
from pathlib import Path
from importlib.machinery import ExtensionFileLoader
ROOT=Path(__file__).resolve().parents[2]

def main():
    candidate=ROOT/'artifacts/shared-recovery-hsm-2026-10-21/candidate'
    core=ROOT/'artifacts/email-code-lifetime-2026-10-21/compiled-core'
    observed={}
    def sha(p):
        if p.is_symlink() or not p.is_file() or p.resolve()!=p or p.stat().st_nlink!=1:raise ValueError('REGULAR_CANONICAL_FILE_REQUIRED')
        
        if p.stat().st_size>32*1024*1024:raise ValueError('BOUNDED_FILE_REQUIRED')
        d=hashlib.sha256(p.read_bytes()).hexdigest();observed[str(p.relative_to(ROOT))]=d;return d
    inv=json.loads((candidate/'inventory.json').read_text());sha(candidate/'inventory.json')
    if inv['scope']!='shared-recovery-hsm-compiled-software-candidate-not-release' or inv['release_approved'] is not False or inv['cython']!='3.1.4' or inv['setuptools']!='80.9.0':raise ValueError('CANDIDATE_PROFILE_REQUIRED')
    if inv['artifact']!='shared_recovery_hsm.'+inv['soabi']+'.so':raise ValueError('EXACT_ARTIFACT_REQUIRED')
    for flag in ('release_approved','production_ready','registration_activated','live_signing_enabled','hardware_attestation_verified','full_identifier_obfuscation','integrated_with_production_host'):
        if inv.get(flag) is not False:raise ValueError('UNAPPROVED_CANDIDATE_REQUIRED')
    for flag in ('source_free','docstrings_removed','hidden_native_visibility'):
        if inv.get(flag) is not True:raise ValueError('HARDENED_CANDIDATE_REQUIRED')
    if sha(ROOT/'components/protected-account-recovery/shared_recovery_hsm.py')!=inv['source_sha256'] or sha(candidate/inv['artifact'])!=inv['artifact_sha256']:raise ValueError('ARTIFACT_HASH_MISMATCH')
    if {p.name for p in candidate.iterdir()}!={inv['artifact'],'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'}:raise ValueError('CLOSED_CANDIDATE_REQUIRED')
    ci=json.loads((core/'inventory.json').read_text());sha(core/'inventory.json')
    if ci['release_approved'] is not False or ci['profile']!='all' or ci['soabi']!=inv['soabi']:raise ValueError('MATCHING_CORE_REQUIRED')
    if ci.get('scope')!='compiled-python-software-candidate-only':raise ValueError('CORE_PROFILE_REQUIRED')
    for flag in ('hardware_attestation_verified','production_ready','live_signing_enabled','full_identifier_obfuscation'):
        if ci.get(flag) is not False:raise ValueError('UNAPPROVED_CORE_REQUIRED')
    for entries in (ci['sources'],ci['artifacts']):
        for name in entries:
            if Path(name).is_absolute() or '..' in Path(name).parts:raise ValueError('SAFE_RELATIVE_PATH_REQUIRED')
    current={str(p.relative_to(ROOT)) for p in (ROOT/'components/tee-wallet-custody/imortal_custody').glob('*.py')}|{'components/linux-device-host/host.py'}
    if set(ci['sources'])!=current:raise ValueError('COMPLETE_CORE_REQUIRED')
    for name,value in ci['sources'].items():
        if sha(ROOT/name)!=value:raise ValueError('CORE_SOURCE_CHANGED')
    for name,value in ci['artifacts'].items():
        if sha(core/name)!=value:raise ValueError('CORE_ARTIFACT_CHANGED')
    expected=set(ci['artifacts'])|{'inventory.json'}
    if {str(p.relative_to(core)) for p in core.rglob('*') if p.is_file()}!=expected:raise ValueError('CLOSED_CORE_REQUIRED')
    sys.path[:0]=[str(candidate),str(core),str(ROOT/'components/tee-wallet-custody/tests'),str(ROOT/'components/protected-account-recovery')]
    import shared_recovery_hsm
    if not isinstance(shared_recovery_hsm.__loader__,ExtensionFileLoader):raise ValueError('COMPILED_ADAPTER_REQUIRED')
    suite=unittest.defaultTestLoader.loadTestsFromName('test_shared_recovery_hsm.SharedHsmTests')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    for name,module in tuple(sys.modules.items()):
        if name=='shared_recovery_hsm' or name=='imortal_custody' or name.startswith('imortal_custody.'):
            if not isinstance(module.__loader__,ExtensionFileLoader):raise ValueError('NO_SOURCE_FALLBACK')
            p=Path(module.__file__).resolve()
            if not p.is_relative_to(candidate if name=='shared_recovery_hsm' else core):raise ValueError('WRONG_ARTIFACT')
    sha(Path(__file__).resolve());sha(ROOT/'components/protected-account-recovery/test_shared_recovery_hsm.py')
    passed=result.wasSuccessful() and result.testsRun==14 and not result.skipped and not result.expectedFailures
    report=dict(scope='compiled-shared-recovery-hsm-synthetic-checks',passed=passed,tests_run=result.testsRun,source_fallback=False,production_ready=False,live_signing_enabled=False,hardware_attestation_verified=False,full_identifier_obfuscation=False,sha256=observed)
    (candidate.parent/'acceptance.json').write_text(json.dumps(report,indent=2)+'\n')
    return 0 if passed else 1
if __name__=='__main__':raise SystemExit(main())
