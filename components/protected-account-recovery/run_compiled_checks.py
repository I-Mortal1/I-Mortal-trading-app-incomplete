#!/usr/bin/env python3
"""Check exact recovery/core candidates and run synthetic software fixtures only."""
import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]


def artifact_path(path):
    if not path.is_absolute() or path.resolve()!=path or not path.is_relative_to(ROOT/'artifacts'):
        raise ValueError('CANONICAL_PROJECT_ARTIFACT_PATH_REQUIRED')
    return path


def regular(path,limit):
    if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1 or path.stat().st_size>limit:
        raise ValueError('REGULAR_BOUNDED_PUBLIC_FILE_REQUIRED')
    return path.read_bytes()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate',type=Path,required=True)
    parser.add_argument('--core-candidate',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    candidate=artifact_path(args.candidate);core=artifact_path(args.core_candidate);report=artifact_path(args.report)
    if report.exists() or not report.parent.is_dir() or any(report.is_relative_to(p) for p in (candidate,core)):
        raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    spec=importlib.util.spec_from_file_location('reviewed_hardening',ROOT/'tools/release-hardening/harden-project.py')
    review=importlib.util.module_from_spec(spec);spec.loader.exec_module(review)
    current=review.load_review(ROOT)
    plan=current.mail.document(ROOT,'deployment/registration-core/activation/titan-mail.pending.json')
    pinned_base=Path(plan['software_evidence_report']).parent/'compiled-candidate'
    expected_core=current.mail.document(ROOT,str(pinned_base/'inventory.json'))
    core_raw=regular(core/'inventory.json',1024*1024)
    if json.loads(core_raw)!=expected_core:raise ValueError('CURRENT_REVIEWED_CORE_REQUIRED')
    inventory_raw=regular(candidate/'inventory.json',1024*1024)
    inventory=json.loads(inventory_raw)
    name=inventory['artifact']
    if type(name) is not str or Path(name).name!=name or not name.startswith('recovery_authorization.') or not name.endswith('.so'):
        raise ValueError('RECOVERY_EXTENSION_REQUIRED')
    if any(inventory.get(k) is not False for k in ('release_approved','production_ready','registration_activated','live_signing_enabled')):
        raise ValueError('UNAPPROVED_CANDIDATE_REQUIRED')
    source=ROOT/'components/protected-account-recovery/recovery_authorization.py'
    if hashlib.sha256(regular(source,1024*1024)).hexdigest()!=inventory['source_sha256']:
        raise ValueError('CURRENT_SOURCE_REQUIRED')
    checks={candidate/name:inventory['artifact_sha256'],candidate/'inventory.json':hashlib.sha256(inventory_raw).hexdigest(),
            core/'inventory.json':hashlib.sha256(core_raw).hexdigest(),source:inventory['source_sha256']}
    for item,sha in expected_core['artifacts'].items():
        review.artifact_name(item);checks[core/item]=sha
    if {p.relative_to(core).as_posix() for p in core.rglob('*') if p.is_file()}!=set(expected_core['artifacts'])|{'inventory.json'}:
        raise ValueError('SOURCE_FREE_CORE_REQUIRED')
    if {p.name for p in candidate.iterdir()}!={name,'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'}:
        raise ValueError('SOURCE_FREE_RECOVERY_CANDIDATE_REQUIRED')
    for test in ('test_authorization.py','test_account_integration.py'):
        path=Path(__file__).with_name(test);checks[path]=hashlib.sha256(regular(path,1024*1024)).hexdigest()
    checks[Path(__file__)]=hashlib.sha256(regular(Path(__file__),1024*1024)).hexdigest()
    def unchanged():
        for path,sha in checks.items():
            if hashlib.sha256(regular(path,32*1024*1024)).hexdigest()!=sha:raise ValueError('SOURCE_OR_CANDIDATE_CHANGED')
    unchanged()
    sys.path[:0]=[str(candidate),str(core),str(Path(__file__).parent)]
    import recovery_authorization
    if Path(recovery_authorization.__file__).resolve()!=candidate/name or not isinstance(recovery_authorization.__loader__,importlib.machinery.ExtensionFileLoader):
        raise ValueError('COMPILED_RECOVERY_IMPORT_REQUIRED')
    suite=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(n) for n in ('test_authorization','test_account_integration'))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    for key,module in list(sys.modules.items()):
        if key=='imortal_custody' or key.startswith('imortal_custody.'):
            if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(core):
                raise ValueError('CORE_SOURCE_FALLBACK_DENIED')
    unchanged()
    passed=result.wasSuccessful() and result.testsRun==30 and not result.skipped and not result.expectedFailures
    data=dict(scope='compiled-recovery-authorization-software-fixtures-only',tests_run=result.testsRun,
        skipped=len(result.skipped),failures=len(result.failures),errors=len(result.errors),expected_failures=len(result.expectedFailures),passed=passed,source_fallback=False,
        test_runner_sha256=checks[Path(__file__)],artifact_sha256=inventory['artifact_sha256'],source_sha256=inventory['source_sha256'],
        inventory_sha256=hashlib.sha256(inventory_raw).hexdigest(),
        core_inventory_sha256=hashlib.sha256(core_raw).hexdigest(),
        test_source_sha256={p.name:sha for p,sha in checks.items() if p.parent==Path(__file__).parent and p.name.startswith('test_')},
        production_ready=False,
        registration_activated=False,live_signing_enabled=False)
    with report.open('x') as output:json.dump(data,output,indent=2)
    return 0 if passed else 1


if __name__=='__main__':raise SystemExit(main())
