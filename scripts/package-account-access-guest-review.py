#!/usr/bin/env python3
"""Public compiled account-access review handoff; never a deployment approval."""
import argparse
import hashlib
import importlib.util
import json
import math
import re
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def review_json(raw):
    # I_Mortal: parse metadata only; never turn report data into read authority.
    def pairs(rows):
        result={}
        for key,value in rows:
            if key in result:raise ValueError()
            result[key]=value
        return result
    def integer(value):
        if len(value.lstrip('-'))>20:raise ValueError()
        return int(value)
    def number(value):
        if len(value)>64:raise ValueError()
        result=float(value)
        if not math.isfinite(result):raise ValueError()
        return result
    def constant(value):raise ValueError()
    try:
        if type(raw) is not bytes or not 1<=len(raw)<=2*1024*1024:raise ValueError()
        text=raw.decode('utf-8','strict')
        depth=0;tokens=0;quoted=False;escaped=False
        for char in text:
            if quoted:
                if escaped:escaped=False
                elif char=='\\':escaped=True
                elif char=='"':quoted=False
                continue
            if char=='"':quoted=True
            elif char in '{[':
                depth+=1;tokens+=1
                if depth>16:raise ValueError()
            elif char in '}]':
                depth-=1;tokens+=1
                if depth<0:raise ValueError()
            elif char in ',:':tokens+=1
            if tokens>65536:raise ValueError()
        if depth or quoted:raise ValueError()
        value=json.loads(text,object_pairs_hook=pairs,parse_int=integer,parse_float=number,parse_constant=constant)
        if type(value) is not dict:raise ValueError()
        return value
    except Exception:raise ValueError('REVIEW_JSON_INVALID') from None

def reviewed_source_pins(sources,tests):
    # I_Mortal: hash consistency never grants arbitrary project-file read authority.
    result={}
    for rows,kind,limit in ((sources,'core',256),(tests,'test',512)):
        if type(rows) is not dict or not 1<=len(rows)<=limit:raise ValueError('REVIEW_SOURCE_MAP_REQUIRED')
        for name,digest in rows.items():
            if type(name) is not str or type(digest) is not str or re.fullmatch(r'[0-9a-f]{64}',digest) is None:raise ValueError('REVIEW_SOURCE_PIN_REQUIRED')
            if kind=='core':
                allowed=name=='components/linux-device-host/host.py' or re.fullmatch(r'components/tee-wallet-custody/imortal_custody/[a-z_][a-z0-9_]*\.py',name) is not None
            else:
                allowed=name=='scripts/test-compiled-authentication.py' or re.fullmatch(r'components/(?:tee-wallet-custody/tests/[A-Za-z_][A-Za-z0-9_]*|linux-device-host/test_[A-Za-z0-9_]+)\.py',name) is not None
            if not allowed or name in result:raise ValueError('REVIEW_SOURCE_PATH_DENIED')
            result[name]=digest
    return result

def package(core,recovery,sql,wheelhouse,evidence,output):
    for p in (core,recovery,sql,evidence,output):
        if not p.is_absolute() or p.resolve()!=p or not p.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_PROJECT_ARTIFACT_REQUIRED')
    if output.exists():raise ValueError('FRESH_PACKAGE_REQUIRED')
    # I_Mortal: load private operator dependencies only for an explicit operation.
    base=load('mail_review_package',ROOT/'scripts/package-mail-guest-review.py')
    # The mail image helper is operation-local; importing base performs no builder load.
    spec=base.importlib.util.spec_from_file_location('mail_image',ROOT/'deployment/registration-core/immutable-worker/build-mail-candidate.py')
    image=base.importlib.util.module_from_spec(spec);spec.loader.exec_module(image)
    raw=image.worker.regular(core/'inventory.json',max_bytes=2*1024*1024);inventory=review_json(raw)
    summary=review_json(image.worker.regular(evidence,max_bytes=2*1024*1024))
    if (summary.get('scope')!='integrated-local-authentication-software-acceptance-not-production'
            or summary.get('passed') is not True or summary.get('tests_run')!=814 or summary.get('skipped')!=0
            or summary.get('inventory_sha256')!=hashlib.sha256(raw).hexdigest()
            or summary.get('production_ready') is not False):raise ValueError('CURRENT_INTEGRATED_SOFTWARE_EVIDENCE_REQUIRED')
    report_raw=image.worker.regular(evidence.parent/'full-authentication-tests.json',max_bytes=2*1024*1024);report=review_json(report_raw)
    if hashlib.sha256(report_raw).hexdigest()!=summary.get('report_sha256') or report.get('passed') is not True:raise ValueError('SOFTWARE_REPORT_BINDING_REQUIRED')
    if (type(report.get('expected_tests')) is not int or report['expected_tests']!=814
            or type(report.get('tests_run')) is not int or report['tests_run']!=814):raise ValueError('EXACT_INTEGRATED_COUNT_REQUIRED')
    for field in ('skipped','errors','failures','expected_failures'):
        if type(report.get(field)) is not int or report[field]!=0:raise ValueError('COMPLETE_INTEGRATED_RESULT_REQUIRED')
    for field in ('source_fallback','production_ready','live_signing_enabled','hardware_verified','full_identifier_obfuscation'):
        if report.get(field) is not False:raise ValueError('SOFTWARE_EVIDENCE_CANNOT_APPROVE_RELEASE')
    stable={core/'inventory.json':hashlib.sha256(raw).hexdigest(),evidence:hashlib.sha256(image.worker.regular(evidence,max_bytes=2*1024*1024)).hexdigest(),evidence.parent/'full-authentication-tests.json':hashlib.sha256(report_raw).hexdigest()}
    for name,sha in reviewed_source_pins(inventory.get('sources'),report.get('test_source_sha256')).items():
        if hashlib.sha256(image.worker.regular(ROOT/name)).hexdigest()!=sha:raise ValueError('CURRENT_SOURCE_REQUIRED')
        stable[ROOT/name]=sha
    output.mkdir(mode=0o700)
    base.package(core,hashlib.sha256(raw).hexdigest(),wheelhouse,output/'mail-inputs')
    with zipfile.ZipFile(output/'mail-inputs/imortal-mail-cp312-review.zip') as z:files={n:z.read(n) for n in z.namelist()}
    for service,module,folder in (('recovery_authorization','recovery_authorization',recovery),('sql_admission','admission',sql)):
        inv_raw=image.worker.regular(folder/'inventory.json',max_bytes=2*1024*1024);inv=review_json(inv_raw)
        source=ROOT/('components/protected-account-recovery/recovery_authorization.py' if service=='recovery_authorization' else 'components/protected-sql-admission/admission.py')
        if inv.get('source_sha256')!=hashlib.sha256(image.worker.regular(source)).hexdigest():raise ValueError('CURRENT_SERVICE_SOURCE_REQUIRED')
        name=module+'.cpython-312-x86_64-linux-gnu.so';data=image.worker.regular(folder/name)
        if inv.get('artifact')!=name or inv.get('artifact_sha256')!=hashlib.sha256(data).hexdigest():raise ValueError('CURRENT_SERVICE_BINARY_REQUIRED')
        if {p.name for p in folder.iterdir()}!={name,'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'}:raise ValueError('SOURCE_FREE_SERVICE_TREE_REQUIRED')
        files['services/'+service+'/inventory.json']=inv_raw;files['services/'+service+'/'+name]=data
        stable[folder/'inventory.json']=hashlib.sha256(inv_raw).hexdigest();stable[folder/name]=hashlib.sha256(data).hexdigest();stable[source]=inv['source_sha256']
    additions=['components/tee-wallet-custody/tests/test_auth_postgres.py','components/tee-wallet-custody/tests/test_registration_composition.py','components/tee-wallet-custody/tests/test_account_devices.py','components/tee-wallet-custody/tests/test_linked_recovery.py','components/protected-account-recovery/test_authorization.py','components/protected-account-recovery/test_account_integration.py','components/protected-sql-admission/test_admission.py']
    for name in additions:
        files['tests/'+Path(name).name]=image.worker.regular(ROOT/name)
        stable[ROOT/name]=hashlib.sha256(files['tests/'+Path(name).name]).hexdigest()
    files['review-account-access-candidate.py']=image.worker.regular(ROOT/'scripts/review-account-access-candidate.py')
    manifest=dict(protocol='imortal-account-access-guest-software-review-v1',files={n:hashlib.sha256(v).hexdigest() for n,v in sorted(files.items())},release_approved=False,production_ready=False,registration_activated=False,live_signing_enabled=False)
    manifest_raw=(json.dumps(manifest,indent=2)+'\n').encode();files['account-access-review.json']=manifest_raw
    archive=output/'imortal-account-access-guest-review.zip'
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
        for name,data in sorted(files.items()):z.writestr(name,data)
    result=dict(scope='public-account-access-software-handoff-not-approved-release',archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),files=len(files),first_party_runtime_source_included=False,test_fixture_source_included=True,credentials_included=False,hardware_attestation_verified=False,production_ready=False,registration_activated=False,live_signing_enabled=False)
    if image.snapshot(core,hashlib.sha256(raw).hexdigest()) is None:raise ValueError('CORE_REQUIRED')
    for path,digest in stable.items():
        if hashlib.sha256(image.worker.regular(path,max_bytes=2*1024*1024 if path.suffix=='.json' else image.worker.MAX_FILE)).hexdigest()!=digest:raise ValueError('PACKAGE_INPUT_CHANGED')
    (output/'handoff.json').write_text(json.dumps(result,indent=2)+'\n');return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('core','recovery','sql','wheelhouse','evidence','output'):p.add_argument('--'+name,type=Path,required=True)
    print(json.dumps(package(**vars(p.parse_args())),indent=2))
