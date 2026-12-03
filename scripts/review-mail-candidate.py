#!/usr/bin/env python3
"""Offline source-free guest review with synthetic mail/root fixtures only.

Run python3 -I -B -S in a fresh public review directory. Not a service installer.
"""
import hashlib
import importlib
import importlib.machinery
import importlib.util
import io
import json
from pathlib import Path
import platform
import sys
import unittest


def complete(result, expected):
    return (type(expected) is int and expected>0 and type(result.testsRun) is int
            and result.testsRun==expected and result.wasSuccessful()
            and not result.skipped and not result.expectedFailures)


def review(root):
    if not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        raise ValueError('Isolated review required')
    if sys.version_info[:2] != (3,12) or platform.machine() != 'x86_64':
        raise ValueError('CPython 3.12 x86_64 required')
    candidate=root/'candidate'
    inventory=json.loads((candidate/'inventory.json').read_text())
    expected=inventory['artifacts']
    def verify():
        if {str(p.relative_to(candidate)) for p in candidate.rglob('*') if p.is_file()} != set(expected)|{'inventory.json'}:
            raise ValueError('Unexpected candidate files')
        if json.loads((candidate/'inventory.json').read_text()) != inventory:raise ValueError('Inventory changed')
        for name,sha in expected.items():
            p=candidate/name
            if p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest()!=sha:raise ValueError('Candidate changed')
    verify()
    spec=importlib.util.spec_from_file_location('offline_libraries',root/'prepare-python-runtime.py')
    helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
    archives=helper.wheels(root/'wheels',helper.requirements((root/'requirements.lock').read_bytes()))
    libraries=root/'review-libraries'
    helper.extract_verified_wheels(archives,libraries)
    sys.path[:0]=[str(candidate),str(libraries),str(root/'tests')]
    for name in expected:
        path=Path(name)
        module=('imortal_host' if path.parent==Path('.') else 'imortal_custody'
                if path.name.startswith('__init__.') else 'imortal_custody.'+path.name.split('.')[0])
        item=importlib.import_module(module)
        if (not isinstance(item.__loader__,importlib.machinery.ExtensionFileLoader)
                or Path(item.__file__).resolve()!=candidate/path):raise ValueError('Source fallback')
    names=['test_mailbox_worker', 'test_mailbox_factory', 'test_mailbox_plans', 'test_mailbox_listener', 'test_mailbox_receiver', 'test_mailbox_tls', 'test_release_status', 'test_google_snp_channel', 'test_operation_boundary', 'test_client_release', 'test_google_hsm', 'test_evm_runtime_authority', 'test_snp_runtime', 'test_titan_inputs', 'test_titan_admission', 'test_titan_authority','test_titan_composition','test_titan_enrollment','test_titan_credentials','test_titan_email',
           'test_titan_quota','test_email_verification','test_registration_email_bridge']
    suite=unittest.defaultTestLoader.loadTestsFromNames(names)
    expected_tests=suite.countTestCases()
    result=unittest.TextTestRunner(stream=io.StringIO()).run(suite)
    passed=complete(result,expected_tests)
    verify()
    for name,item in list(sys.modules.items()):
        if name=='imortal_custody' or name.startswith('imortal_custody.') or name=='imortal_host':
            if (not isinstance(item.__loader__,importlib.machinery.ExtensionFileLoader)
                    or candidate not in Path(item.__file__).resolve().parents):raise ValueError('Source fallback')
    return dict(scope='isolated-target-guest-software-review-not-attestation',
        python_version=platform.python_version(),libc=platform.libc_ver(),
        modules_loaded=len(expected),tests_run=result.testsRun,expected_tests=expected_tests,skipped=len(result.skipped),expected_failures=len(result.expectedFailures),failures=len(result.failures),
        errors=len(result.errors),passed=passed,source_fallback=False,
        synthetic_test_keys_generated=True,synthetic_loopback_tls_exercised=passed,real_wallet_keys_accessed=False,hsm_opened=False,
        credentials_accessed=False,email_sent=False,services_installed=False,
        hardware_attestation_verified=False,production_ready=False,live_signing_enabled=False)


if __name__=='__main__':
    try:
        result=review(Path(__file__).resolve().parent)
        print(json.dumps(result,sort_keys=True));raise SystemExit(0 if result['passed'] else 1)
    except Exception:
        print(json.dumps(dict(scope='isolated-target-guest-software-review-not-attestation',
            passed=False,error='ISOLATED_MAIL_REVIEW_FAILED',production_ready=False)))
        raise SystemExit(1)
