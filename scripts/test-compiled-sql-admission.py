#!/usr/bin/env python3
"""Explicitly pinned compiled SQL software checks; never approves deployment."""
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
    service=builder.service_snapshot(ROOT,'sql-admission',a.candidate,a.inventory_sha)
    core=builder.mail.snapshot(a.core,a.core_inventory_sha)
    core_inventory=json.loads((a.core/'inventory.json').read_bytes())
    checks=source_paths(core_inventory)
    test=ROOT/'components/protected-sql-admission/test_admission.py'
    for path in (test,Path(__file__).resolve()):checks[path]=hashlib.sha256(builder.worker.regular(path)).hexdigest()
    def unchanged():
        if builder.service_snapshot(ROOT,'sql-admission',a.candidate,a.inventory_sha)!=service or builder.mail.snapshot(a.core,a.core_inventory_sha)!=core:raise ValueError('CANDIDATE_CHANGED')
        for path,sha in checks.items():
            if hashlib.sha256(builder.worker.regular(path)).hexdigest()!=sha:raise ValueError('SOURCE_OR_TEST_CHANGED')
    unchanged()
    sys.path[:0]=[str(a.candidate),str(a.core),str(test.parent)]
    import admission,imortal_custody.auth_postgres
    if not isinstance(admission.__loader__,importlib.machinery.ExtensionFileLoader) or Path(admission.__file__).resolve()!=a.candidate/'admission.cpython-312-x86_64-linux-gnu.so':raise ValueError('COMPILED_ADMISSION_REQUIRED')
    suite=unittest.defaultTestLoader.loadTestsFromName('test_admission')
    if suite.countTestCases()!=33:raise ValueError('EXACT_TEST_SUITE_REQUIRED')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    unchanged()
    for name,module in list(sys.modules.items()):
        if name=='imortal_custody' or name.startswith('imortal_custody.'):
            if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(a.core):raise ValueError('SOURCE_FALLBACK_DENIED')
    passed=result.wasSuccessful() and result.testsRun==33 and not result.skipped and not result.expectedFailures
    report=dict(scope='explicitly-pinned-compiled-sql-admission-software-only',passed=passed,expected_tests=33,tests_run=result.testsRun,
        failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),expected_failures=len(result.expectedFailures),
        inventory_sha256=a.inventory_sha,core_inventory_sha256=a.core_inventory_sha,source_fallback=False,
        input_source_sha256={str(path.relative_to(ROOT)):sha for path,sha in checks.items()},
        full_identifier_obfuscation=False,hardware_attestation_verified=False,release_approved=False,production_ready=False,registration_activated=False,live_signing_enabled=False)
    with a.report.open('x') as stream:json.dump(report,stream,indent=2)
    return 0 if passed else 1

if __name__=='__main__':raise SystemExit(main())
