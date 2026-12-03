#!/usr/bin/env python3
"""Pinned compiled target-adapter software checks; no deployment or activation."""
import argparse
import hashlib
import importlib
import importlib.machinery
import json
from pathlib import Path
import sys
import sysconfig
import unittest

ROOT=Path(__file__).resolve().parents[2]


def run(candidate,authorization_candidate,core_candidate,report):
    observed={}
    for p in (candidate,authorization_candidate,core_candidate,report):
        if not p.is_absolute() or p.resolve()!=p or not p.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_REQUIRED')
    if report.exists() or any(report.is_relative_to(p) for p in (candidate,authorization_candidate,core_candidate)):raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    if sysconfig.get_config_var('SOABI')!='cpython-312-x86_64-linux-gnu':raise ValueError('PINNED_ABI_REQUIRED')
    def read(p):
        if p.resolve()!=p or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>32*1024*1024:raise ValueError('BOUNDED_REGULAR_INPUT_REQUIRED')
        raw=p.read_bytes();observed[str(p.relative_to(ROOT))]=hashlib.sha256(raw).hexdigest();return raw
    def checked(p,pin):
        if hashlib.sha256(read(p)).hexdigest()!=pin:raise ValueError('INPUT_HASH_MISMATCH')
    modules={}
    for folder,name,component in ((candidate,'shared_recovery_target','shared-target-recovery'),
            (authorization_candidate,'shared_recovery_authorization','shared-recovery-authorization')):
        inv=json.loads(read(folder/'inventory.json'))
        if inv.get('scope')!=component+'-compiled-software-candidate-not-release' or inv.get('soabi')!=sysconfig.get_config_var('SOABI') or inv.get('cython')!='3.1.4' or inv.get('setuptools')!='80.9.0':raise ValueError('PINNED_COMPONENT_PROFILE_REQUIRED')
        for flag in ('source_free','docstrings_removed','hidden_native_visibility'):
            if inv.get(flag) is not True:raise ValueError('SOURCE_FREE_COMPONENT_REQUIRED')
        for flag in ('release_approved','production_ready','registration_activated','live_signing_enabled','hardware_attestation_verified','full_identifier_obfuscation','integrated_with_production_host'):
            if inv.get(flag) is not False:raise ValueError('UNAPPROVED_COMPONENT_REQUIRED')
        artifact=name+'.'+inv['soabi']+'.so'
        if inv.get('artifact')!=artifact:raise ValueError('EXACT_ARTIFACT_REQUIRED')
        checked(folder/artifact,inv['artifact_sha256']);checked(ROOT/'components/protected-account-recovery'/str(name+'.py'),inv['source_sha256'])
        if {p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()}!={artifact,'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'}:raise ValueError('CLOSED_COMPONENT_REQUIRED')
        modules[name]=folder/artifact
    core=json.loads(read(core_candidate/'inventory.json'))
    if core.get('profile')!='all' or core.get('scope')!='compiled-python-software-candidate-only' or core.get('soabi')!=sysconfig.get_config_var('SOABI') or core.get('cython')!='3.1.4' or core.get('setuptools')!='80.9.0':raise ValueError('PINNED_CORE_REQUIRED')
    for flag in ('docstrings_removed','hidden_native_visibility','unneeded_symbols_removed'):
        if core.get(flag) is not True:raise ValueError('HARDENED_CORE_REQUIRED')
    for flag in ('release_approved','production_ready','live_signing_enabled','hardware_attestation_verified','full_identifier_obfuscation'):
        if core.get(flag) is not False:raise ValueError('UNAPPROVED_CORE_REQUIRED')
    expected={str(p.relative_to(ROOT)) for p in (ROOT/'components/tee-wallet-custody/imortal_custody').glob('*.py')}|{'components/linux-device-host/host.py'}
    if set(core.get('sources',{}))!=expected or len(core.get('artifacts',{}))!=102:raise ValueError('COMPLETE_CORE_REQUIRED')
    for name,pin in core['sources'].items():checked(ROOT/name,pin)
    for name,pin in core['artifacts'].items():
        if Path(name).is_absolute() or '..' in Path(name).parts or not name.endswith('.so'):raise ValueError('SAFE_CORE_PATH_REQUIRED')
        path=core_candidate/name;checked(path,pin)
        module='imortal_host' if path.name.startswith('imortal_host.') else 'imortal_custody' if path.name.startswith('__init__.') else 'imortal_custody.'+path.name.split('.')[0]
        modules[module]=path
    if {p.relative_to(core_candidate).as_posix() for p in core_candidate.rglob('*') if p.is_file()}!={'inventory.json',*core['artifacts']}:raise ValueError('CLOSED_CORE_REQUIRED')
    if len(modules)!=104:raise ValueError('COMPLETE_COMPILED_MODULE_SET_REQUIRED')
    # Test/helper source only. Runtime implementation modules are preloaded from
    # exact extensions before test paths become importable.
    for folder in ('components/protected-account-recovery','components/tee-wallet-custody/tests'):
        for p in (ROOT/folder).glob('test_*.py'):read(p)
    read(Path(__file__).resolve())
    if set(modules).intersection(sys.modules):raise ValueError('PRELOADED_RUNTIME_FORBIDDEN')
    sys.path[:0]=[str(core_candidate),str(candidate),str(authorization_candidate)]
    for name in modules:
        m=importlib.import_module(name)
        if not isinstance(m.__loader__,importlib.machinery.ExtensionFileLoader) or Path(m.__file__).resolve()!=modules[name]:raise ValueError('SOURCE_FALLBACK_FORBIDDEN')
    sys.path[:0]=[str(ROOT/'components/protected-account-recovery'),str(ROOT/'components/tee-wallet-custody/tests')]
    suite=unittest.defaultTestLoader.loadTestsFromName('test_shared_recovery_target.SharedTargetTests')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    for name,pin in observed.items():
        if hashlib.sha256(read(ROOT/name)).hexdigest()!=pin:raise ValueError('INPUT_CHANGED_DURING_CHECK')
    for name,path in modules.items():
        m=sys.modules[name]
        if not isinstance(m.__loader__,importlib.machinery.ExtensionFileLoader) or Path(m.__file__).resolve()!=path:raise ValueError('RUNTIME_PROVENANCE_CHANGED')
    if any(name.startswith('imortal_custody.') and name not in modules for name in sys.modules):raise ValueError('UNEXPECTED_CORE_IMPORT')
    if not result.wasSuccessful() or result.testsRun!=13 or result.skipped or result.expectedFailures:raise ValueError('COMPLETE_TARGET_SUITE_REQUIRED')
    row=dict(scope='compiled-shared-target-software-checks-not-production-acceptance',passed=True,tests_run=result.testsRun,
             compiled_modules_loaded=len(modules),source_fallback=False,source_and_artifact_sha256=observed,
             production_ready=False,registration_activated=False,recovery_activated=False,live_signing_enabled=False,
             hardware_attestation_verified=False,real_hsm_used=False,real_credentials_accessed=False,email_sent=False,
             integrated_with_production_host=False,full_identifier_obfuscation=False)
    with report.open('x') as f:json.dump(row,f,indent=2);f.write('\n')
    return row


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','authorization-candidate','core-candidate','report'):parser.add_argument('--'+name,type=Path,required=True)
    try:print(json.dumps(run(**vars(parser.parse_args())),indent=2))
    except Exception:raise SystemExit('SHARED_TARGET_SOFTWARE_CHECK_FAILED; no activation or key release') from None
