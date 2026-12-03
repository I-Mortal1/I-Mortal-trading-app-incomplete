#!/usr/bin/env python3
"""Explicitly pinned compiled recovery software checks; never approves deployment."""
import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import re
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]

def source_paths(inventory):
    sources=inventory.get('sources')
    if type(sources) is not dict or not 1<=len(sources)<=256:raise ValueError('BOUNDED_CORE_SOURCES_REQUIRED')
    result={}
    for name,sha in sources.items():
        if (type(name) is not str or not (name=='components/linux-device-host/host.py' or
                re.fullmatch(r'components/tee-wallet-custody/imortal_custody/[a-z_][a-z0-9_]*\.py',name))
                or type(sha) is not str or not re.fullmatch('[0-9a-f]{64}',sha)):
            raise ValueError('EXPECTED_PUBLIC_CORE_SOURCE_REQUIRED')
        result[ROOT/name]=sha
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','core','report'):parser.add_argument('--'+name,type=Path,required=True)
    for name in ('inventory-sha','core-inventory-sha'):parser.add_argument('--'+name,required=True)
    a=parser.parse_args()
    for path in (a.candidate,a.core,a.report):
        if not path.is_absolute() or path.resolve()!=path or not path.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_REQUIRED')
    if a.report.exists() or any(a.report.is_relative_to(path) for path in (a.candidate,a.core)):raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    spec=importlib.util.spec_from_file_location('image_input',ROOT/'deployment/registration-core/immutable-worker/build-account-access-candidate.py')
    builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
    # Reuse closed-tree, source/ELF/ABI and unapproved-candidate guards. This
    # validates reviewed bytes, not a production release or provider identity.
    service=builder.service_snapshot(ROOT,'recovery-authorization',a.candidate,a.inventory_sha)
    core=builder.mail.snapshot(a.core,a.core_inventory_sha)
    core_inventory=json.loads((a.core/'inventory.json').read_bytes())
    checks=source_paths(core_inventory)
    test=ROOT/'components/protected-account-recovery/test_authorization.py'
    fixtures=sorted((ROOT/'components/tee-wallet-custody/tests').glob('*.py'))
    fixtures.append(test.parent/'test_account_integration.py')
    for path in fixtures:checks[path]=hashlib.sha256(builder.worker.regular(path)).hexdigest()
    for path in (test,Path(__file__).resolve()):checks[path]=hashlib.sha256(builder.worker.regular(path)).hexdigest()
    def unchanged():
        if builder.service_snapshot(ROOT,'recovery-authorization',a.candidate,a.inventory_sha)!=service or builder.mail.snapshot(a.core,a.core_inventory_sha)!=core:raise ValueError('CANDIDATE_CHANGED')
        for path,sha in checks.items():
            if hashlib.sha256(builder.worker.regular(path)).hexdigest()!=sha:raise ValueError('SOURCE_OR_TEST_CHANGED')
    unchanged()
    sys.path[:0]=[str(a.candidate),str(a.core),str(test.parent)]
    # Fixture modules prepend source directories. Preload the complete compiled
    # package before fixtures run, and verify every origin again afterwards.
    for path in sorted((a.core/'imortal_custody').glob('*.so')):
        leaf=path.name.split('.')[0]
        importlib.import_module('imortal_custody' if leaf=='__init__' else 'imortal_custody.'+leaf)
    import recovery_authorization
    def compiled_origins():
        if not isinstance(recovery_authorization.__loader__,importlib.machinery.ExtensionFileLoader) or Path(recovery_authorization.__file__).resolve()!=a.candidate/'recovery_authorization.cpython-312-x86_64-linux-gnu.so':raise ValueError('COMPILED_RECOVERY_REQUIRED')
        for name,module in list(sys.modules.items()):
            if name=='imortal_custody' or name.startswith('imortal_custody.'):
                if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(a.core):raise ValueError('SOURCE_FALLBACK_DENIED')
    compiled_origins()
    suite=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in ('test_authorization','test_account_integration'))
    if suite.countTestCases()!=30:raise ValueError('EXACT_TEST_SUITE_REQUIRED')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    unchanged()
    compiled_origins()
    for name,module in list(sys.modules.items()):
        if name=='imortal_custody' or name.startswith('imortal_custody.'):
            if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(a.core):raise ValueError('SOURCE_FALLBACK_DENIED')
    passed=result.wasSuccessful() and result.testsRun==30 and not result.skipped and not result.expectedFailures
    report=dict(scope='explicitly-pinned-compiled-recovery-authorization-software-only',passed=passed,expected_tests=30,tests_run=result.testsRun,
        failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),expected_failures=len(result.expectedFailures),
        inventory_sha256=a.inventory_sha,core_inventory_sha256=a.core_inventory_sha,source_fallback=False,
        input_source_sha256={str(path.relative_to(ROOT)):sha for path,sha in checks.items()},
        full_identifier_obfuscation=False,hardware_attestation_verified=False,release_approved=False,production_ready=False,registration_activated=False,live_signing_enabled=False)
    with a.report.open('x') as stream:json.dump(report,stream,indent=2)
    return 0 if passed else 1

if __name__=='__main__':raise SystemExit(main())
