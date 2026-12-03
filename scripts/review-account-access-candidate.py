#!/usr/bin/env python3
"""Pinned offline guest software review. Never attests, deploys or activates."""
import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path,PurePosixPath
import re
import stat
import sys
import unittest

HEX=re.compile(r'[0-9a-f]{64}\Z')
MANIFEST='account-access-review.json'

def regular(path,limit=32*1024*1024):
    if path.resolve()!=path:raise ValueError('LINKED_REVIEW_PATH')
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>limit:raise ValueError('REGULAR_BOUNDED_REVIEW_FILE')
    raw=path.read_bytes()
    if len(raw)>limit:raise ValueError('REVIEW_SIZE_LIMIT')
    return raw

def document(raw):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError('DUPLICATE_REVIEW_FIELD')
            result[key]=value
        return result
    result=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('NONFINITE_REVIEW_FIELD')))
    if type(result) is not dict:raise ValueError('REVIEW_OBJECT_REQUIRED')
    return result

def verify_payload(root,pin):
    if type(pin) is not str or not HEX.fullmatch(pin) or root.resolve()!=root:raise ValueError('PINNED_CANONICAL_REVIEW_REQUIRED')
    raw=regular(root/MANIFEST,1024*1024)
    if hashlib.sha256(raw).hexdigest()!=pin:raise ValueError('REVIEW_MANIFEST_CHANGED')
    row=document(raw)
    if row.get('protocol')!='imortal-account-access-guest-software-review-v1':raise ValueError('REVIEW_PROTOCOL_REQUIRED')
    for flag in ('release_approved','production_ready','registration_activated','live_signing_enabled'):
        if row.get(flag) is not False:raise ValueError('REVIEW_CANNOT_ACTIVATE')
    files=row.get('files')
    if type(files) is not dict or not files or len(files)>1000:raise ValueError('BOUNDED_REVIEW_MAP_REQUIRED')
    snapshot={MANIFEST:hashlib.sha256(raw).hexdigest()};total=0
    for name,digest in files.items():
        if (type(name) is not str or not name or '\\' in name or '\0' in name or PurePosixPath(name).is_absolute()
                or any(p in ('','.','..') for p in name.split('/')) or name==MANIFEST):raise ValueError('REVIEW_PATH_DENIED')
        if type(digest) is not str or not HEX.fullmatch(digest):raise ValueError('REVIEW_HASH_REQUIRED')
        data=regular(root/name);total+=len(data)
        if total>96*1024*1024 or hashlib.sha256(data).hexdigest()!=digest:raise ValueError('REVIEW_PAYLOAD_CHANGED')
        snapshot[name]=digest
    observed=set()
    for path in root.rglob('*'):
        info=path.lstat()
        if stat.S_ISDIR(info.st_mode):continue
        regular(path)
        observed.add(path.relative_to(root).as_posix())
        if len(observed)>1000:raise ValueError('REVIEW_TREE_LIMIT')
    if observed!=set(snapshot):raise ValueError('UNEXPECTED_REVIEW_FILE')
    return row,snapshot

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def review(root,pin):
    if not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:raise ValueError('ISOLATED_NO_SITE_REVIEW_REQUIRED')
    row,snapshot=verify_payload(root,pin)
    for service,module in (('recovery_authorization','recovery_authorization'),('sql_admission','admission')):
        folder=root/'services'/service;inventory=document(regular(folder/'inventory.json',1024*1024))
        name=module+'.cpython-312-x86_64-linux-gnu.so'
        if (inventory.get('artifact')!=name or inventory.get('soabi')!='cpython-312-x86_64-linux-gnu'
                or inventory.get('artifact_sha256')!=snapshot.get('services/'+service+'/'+name)):
            raise ValueError('EXACT_SERVICE_ABI_REQUIRED')
        for flag in ('source_free','docstrings_removed','hidden_native_visibility'):
            if inventory.get(flag) is not True:raise ValueError('SOURCE_FREE_SERVICE_REQUIRED')
        for flag in ('release_approved','production_ready','registration_activated','live_signing_enabled','full_identifier_obfuscation'):
            if inventory.get(flag) is not False:raise ValueError('UNAPPROVED_SERVICE_REQUIRED')
    base=load('isolated_mail_review',root/'review-mail-candidate.py');base_result=base.review(root)
    if base_result.get('passed') is not True:raise ValueError('COMPLETE_MAIL_REVIEW_REQUIRED')
    sys.path[:0]=[str(root/'services/recovery_authorization'),str(root/'services/sql_admission')]
    import recovery_authorization,admission
    names=('test_account_devices','test_linked_recovery','test_authorization','test_account_integration','test_admission')
    suite=unittest.defaultTestLoader.loadTestsFromNames(names);expected=suite.countTestCases()
    result=unittest.TextTestRunner(verbosity=1).run(suite)
    for module,folder in ((recovery_authorization,'recovery_authorization'),(admission,'sql_admission')):
        if (not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader)
                or Path(module.__file__).resolve().parent!=root/'services'/folder):raise ValueError('SERVICE_SOURCE_FALLBACK_DENIED')
    for key,module in list(sys.modules.items()):
        if key=='imortal_custody' or key.startswith('imortal_custody.'):
            if not isinstance(module.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(module.__file__).resolve().is_relative_to(root/'candidate'):raise ValueError('CORE_SOURCE_FALLBACK_DENIED')
    for name,digest in snapshot.items():
        if hashlib.sha256(regular(root/name)).hexdigest()!=digest:raise ValueError('REVIEW_INPUT_CHANGED_DURING_TESTS')
    passed=base.complete(result,expected)
    return dict(scope='isolated-account-access-guest-software-only-not-attestation',passed=passed,
        tests_run=base_result['tests_run']+result.testsRun,expected_tests=base_result['expected_tests']+expected,
        skipped=base_result['skipped']+len(result.skipped),failures=base_result['failures']+len(result.failures),
        errors=base_result['errors']+len(result.errors),expected_failures=len(result.expectedFailures),
        modules_loaded=base_result['modules_loaded']+2,manifest_sha256=pin,source_fallback=False,
        registered_linked_device_proof_required=True,hardware_attestation_verified=False,
        actual_guest_execution_proven=False,full_identifier_obfuscation=False,
        production_ready=False,registration_activated=False,live_signing_enabled=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--manifest-sha256',required=True);args=p.parse_args()
    try:result=review(Path(__file__).resolve().parent,args.manifest_sha256)
    except Exception:
        print(json.dumps(dict(passed=False,error='ACCOUNT_ACCESS_GUEST_REVIEW_FAILED',production_ready=False,live_signing_enabled=False)));return 1
    print(json.dumps(result,sort_keys=True));return 0 if result['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
