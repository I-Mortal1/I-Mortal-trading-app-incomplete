#!/usr/bin/env python3
"""Exact-byte source-free shared-recovery candidate acceptance; never deployment."""
import argparse,hashlib,importlib.machinery,json,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--candidate',type=Path,required=True);p.add_argument('--core-candidate',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();observed={}
    for value in (a.candidate,a.core_candidate,a.report):
        if not value.is_absolute() or value.resolve()!=value or not value.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_PATH_REQUIRED')
    if a.report.exists() or any(a.report.is_relative_to(v) for v in (a.candidate,a.core_candidate)):raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    def read(path,limit=32*1024*1024):
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1 or path.stat().st_size>limit:raise ValueError('REGULAR_BOUNDED_FILE_REQUIRED')
        raw=path.read_bytes();observed[path]=hashlib.sha256(raw).hexdigest();return raw
    inv=json.loads(read(a.candidate/'inventory.json'));core=json.loads(read(a.core_candidate/'inventory.json'))
    for flag in ('release_approved','production_ready','registration_activated','live_signing_enabled','integrated_with_production_host','hardware_attestation_verified','full_identifier_obfuscation'):
        if inv.get(flag) is not False:raise ValueError('UNAPPROVED_CANDIDATE_REQUIRED')
    if inv.get('scope')!='shared-recovery-authorization-compiled-software-candidate-not-release' or inv.get('cython')!='3.1.4' or inv.get('setuptools')!='80.9.0' or inv.get('soabi')!=core.get('soabi') or core.get('release_approved') is not False:raise ValueError('PINNED_MATCHING_CANDIDATE_REQUIRED')
    for flag in ('source_free','docstrings_removed','hidden_native_visibility'):
        if inv.get(flag) is not True:raise ValueError('SOURCE_FREE_CANDIDATE_REQUIRED')
    name='shared_recovery_authorization.'+inv['soabi']+'.so'
    if inv.get('artifact')!=name or hashlib.sha256(read(a.candidate/name)).hexdigest()!=inv.get('artifact_sha256'):raise ValueError('TRANSFORMED_ARTIFACT_MISMATCH')
    src=ROOT/'components/protected-account-recovery/shared_recovery_authorization.py'
    if hashlib.sha256(read(src)).hexdigest()!=inv.get('source_sha256'):raise ValueError('STALE_SHARED_RECOVERY_SOURCE')
    if {v.relative_to(a.candidate).as_posix() for v in a.candidate.rglob('*') if v.is_file()}!={name,'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'}:raise ValueError('CLOSED_CANDIDATE_REQUIRED')
    if core.get('scope')!='compiled-python-software-candidate-only' or core.get('profile')!='all' or core.get('cython')!='3.1.4' or core.get('setuptools')!='80.9.0':raise ValueError('PINNED_CORE_PROFILE_REQUIRED')
    for flag in ('docstrings_removed','hidden_native_visibility','unneeded_symbols_removed'):
        if core.get(flag) is not True:raise ValueError('HARDENED_CORE_REQUIRED')
    for flag in ('full_identifier_obfuscation','hardware_attestation_verified','production_ready','live_signing_enabled'):
        if core.get(flag) is not False:raise ValueError('UNAPPROVED_CORE_REQUIRED')
    if any(not n.endswith('.so') for n in core.get('artifacts',{})):raise ValueError('SOURCE_FREE_CORE_ARTIFACTS_REQUIRED')
    for key in ('sources','artifacts'):
        rows=core.get(key)
        if type(rows) is not dict or not rows:raise ValueError('CORE_INVENTORY_REQUIRED')
        for rel,expected in rows.items():
            if type(rel) is not str or Path(rel).is_absolute() or '..' in Path(rel).parts:raise ValueError('SAFE_RELATIVE_PATH_REQUIRED')
            file=(ROOT if key=='sources' else a.core_candidate)/rel
            if hashlib.sha256(read(file)).hexdigest()!=expected:raise ValueError('CORE_INPUT_MISMATCH')
    current_sources={f.relative_to(ROOT).as_posix() for f in (ROOT/'components/tee-wallet-custody/imortal_custody').glob('*.py')}|{'components/linux-device-host/host.py'}
    if set(core['sources'])!=current_sources:raise ValueError('COMPLETE_CURRENT_CORE_REQUIRED')
    if {v.relative_to(a.core_candidate).as_posix() for v in a.core_candidate.rglob('*') if v.is_file()}!=set(core['artifacts'])|{'inventory.json'}:raise ValueError('CLOSED_CORE_REQUIRED')
    test=ROOT/'components/protected-account-recovery/test_shared_recovery_authorization.py';read(test);read(Path(__file__))
    sys.path[:0]=[str(a.candidate),str(a.core_candidate),str(test.parent)]
    import shared_recovery_authorization
    suite=unittest.defaultTestLoader.loadTestsFromName('test_shared_recovery_authorization')
    if suite.countTestCases()!=38:raise ValueError('COMPLETE_SHARED_RECOVERY_SUITE_REQUIRED')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    for key,module in list(sys.modules.items()):
        if key=='shared_recovery_authorization' or key=='imortal_custody' or key.startswith('imortal_custody.'):
            base=a.candidate if key=='shared_recovery_authorization' else a.core_candidate
            if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(base):raise ValueError('SOURCE_FALLBACK_DENIED')
    for file,d in observed.items():
        if hashlib.sha256(file.read_bytes()).hexdigest()!=d:raise ValueError('INPUT_CHANGED_DURING_ACCEPTANCE')
    passed=result.wasSuccessful() and result.testsRun==38 and not result.skipped and not result.expectedFailures
    report=dict(scope='compiled-shared-recovery-fixtures-not-activation',passed=passed,tests_run=result.testsRun,skipped=len(result.skipped),failures=len(result.failures),errors=len(result.errors),expected_failures=len(result.expectedFailures),source_fallback=False,full_identifier_obfuscation=False,all_platform_device_acceptance=False,hardware_attestation_verified=False,production_ready=False,registration_activated=False,live_signing_enabled=False,sha256={str(f.relative_to(ROOT)):d for f,d in observed.items()})
    with a.report.open('x') as out:json.dump(report,out,indent=2)
    return 0 if passed else 1
if __name__=='__main__':raise SystemExit(main())
