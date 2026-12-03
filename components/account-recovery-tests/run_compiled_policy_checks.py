#!/usr/bin/env python3
"""Exact-byte compiled recovery/session software acceptance, never activation."""
import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
TESTS=('test_account_devices','test_linked_recovery','test_account_integration',
       'test_replacement_device','test_authorization','test_initial_session','test_session_validation')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-candidate',type=Path,required=True)
    parser.add_argument('--authorization-candidate',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args();checks={}
    def path(value):
        if not value.is_absolute() or value.resolve()!=value or not value.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_PATH_REQUIRED')
        return value
    core=path(args.core_candidate);authorization=path(args.authorization_candidate);report=path(args.report)
    if report.exists() or report.is_relative_to(core) or report.is_relative_to(authorization):raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    def read(p,limit=32*1024*1024):
        if p.resolve()!=p or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>limit:raise ValueError('REGULAR_BOUNDED_FILE_REQUIRED')
        raw=p.read_bytes();checks[p]=hashlib.sha256(raw).hexdigest();return raw
    def document(p):return json.loads(read(p,1024*1024))
    spec=importlib.util.spec_from_file_location('recovery_outputs',ROOT/'tools/release-hardening/project_outputs.py')
    outputs=importlib.util.module_from_spec(spec);spec.loader.exec_module(outputs)
    read(ROOT/'tools/release-hardening/project_outputs.py');read(Path(__file__))
    inventory=document(core/'inventory.json')
    if inventory.get('profile')!='all' or inventory.get('release_approved') is not False or inventory.get('full_identifier_obfuscation') is not False:raise ValueError('UNAPPROVED_COMPILED_CORE_REQUIRED')
    sources=inventory.get('sources');artifacts=inventory.get('artifacts')
    current={p.relative_to(ROOT).as_posix() for p in (ROOT/'components/tee-wallet-custody/imortal_custody').glob('*.py')}|{'components/linux-device-host/host.py'}
    if type(sources) is not dict or set(sources)!=current or type(artifacts) is not dict or len(artifacts)!=len(sources):raise ValueError('COMPLETE_CORE_INVENTORY_REQUIRED')
    for name,digest in sources.items():
        outputs.relative_name(name)
        if hashlib.sha256(read(ROOT/name)).hexdigest()!=digest:raise ValueError('STALE_CORE_SOURCE')
    for name,digest in artifacts.items():
        outputs.relative_name(name)
        if not name.endswith('.so') or hashlib.sha256(read(core/name)).hexdigest()!=digest:raise ValueError('CHANGED_COMPILED_CORE')
    outputs.closed_tree(core,set(artifacts)|{'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'})
    inv=document(authorization/'inventory.json');name=inv.get('artifact')
    outputs.relative_name(name)
    if (inv.get('soabi')!=inventory.get('soabi') or name!='recovery_authorization.'+inventory['soabi']+'.so'
            or inv.get('release_approved') is not False or inv.get('full_identifier_obfuscation') is not False):raise ValueError('MATCHING_UNAPPROVED_AUTHORIZATION_REQUIRED')
    if hashlib.sha256(read(ROOT/'components/protected-account-recovery/recovery_authorization.py')).hexdigest()!=inv.get('source_sha256'):raise ValueError('STALE_AUTHORIZATION_SOURCE')
    if hashlib.sha256(read(authorization/name)).hexdigest()!=inv.get('artifact_sha256'):raise ValueError('CHANGED_AUTHORIZATION')
    outputs.closed_tree(authorization,{name,'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'})
    folders=[ROOT/'components/tee-wallet-custody/tests',ROOT/'components/protected-account-recovery',ROOT/'components/account-recovery-tests']
    fixture_paths={p for folder in folders for p in folder.glob('test_*.py')}
    for p in fixture_paths:read(p,1024*1024)
    def unchanged():
        if fixture_paths!={p for folder in folders for p in folder.glob('test_*.py')}:raise ValueError('TEST_SURFACES_CHANGED')
        for p,digest in checks.items():
            if hashlib.sha256(p.read_bytes()).hexdigest()!=digest:raise ValueError('SOURCE_OR_ARTIFACT_CHANGED')
    unchanged()
    sys.path[:0]=[str(core),str(authorization),*(str(p) for p in folders)]
    import imortal_custody.account_devices,recovery_authorization
    suite=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(n) for n in TESTS)
    count=suite.countTestCases()
    if count<60:raise ValueError('COMPLETE_RECOVERY_SESSION_SUITES_REQUIRED')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    for key,module in list(sys.modules.items()):
        if key=='imortal_custody' or key.startswith('imortal_custody.') or key=='recovery_authorization':
            base=authorization if key=='recovery_authorization' else core
            if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(base):raise ValueError('SOURCE_FALLBACK_DENIED')
    unchanged();outputs.closed_tree(core,set(artifacts)|{'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'})
    passed=result.wasSuccessful() and result.testsRun==count and not result.skipped and not result.expectedFailures
    data=dict(scope='compiled-linked-recovery-and-session-fixtures-not-deployment',passed=passed,tests_run=result.testsRun,
        skipped=len(result.skipped),failures=len(result.failures),errors=len(result.errors),expected_failures=len(result.expectedFailures),
        source_fallback=False,source_and_artifact_sha256={p.relative_to(ROOT).as_posix():digest for p,digest in checks.items()},
        all_platform_device_acceptance=False,hardware_attestation_verified=False,full_identifier_obfuscation=False,
        production_ready=False,registration_activated=False,live_signing_enabled=False)
    with report.open('x') as output:json.dump(data,output,indent=2)
    return 0 if passed else 1

if __name__=='__main__':raise SystemExit(main())
