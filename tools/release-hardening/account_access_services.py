"""Local supplementary authentication evidence, never TEE/release authority."""
import hashlib
import json
from pathlib import PurePosixPath
import re

PLAN='deployment/registration-core/activation/protected-account-access.pending.json'
SPECS={
 'sql_admission':('admission','components/protected-sql-admission',('test_admission.py',)),
 'recovery_authorization':('recovery_authorization','components/protected-account-recovery',('test_authorization.py','test_account_integration.py'))}
EXPECTED_TESTS={'sql_admission':33,'recovery_authorization':30}


def select(root,mail,outputs,core_inventory,core_inventory_digest):
    selected={};snapshots={}
    def read(path,limit=1024*1024):
        value=mail.public_file(root,path,limit)
        snapshots[path]=hashlib.sha256(value).hexdigest()
        return value
    def parse(raw):
        def pairs(items):
            value={}
            for key,item in items:
                if key in value:raise ValueError('DUPLICATE_ACCOUNT_ACCESS_FIELD')
                value[key]=item
            return value
        value=json.loads(raw,object_pairs_hook=pairs,
            parse_constant=lambda _:(_ for _ in ()).throw(ValueError('NONFINITE_ACCOUNT_ACCESS_FIELD')))
        if type(value) is not dict:raise ValueError('ACCOUNT_ACCESS_DOCUMENT_REQUIRED')
        return value
    plan=parse(read(PLAN))
    if plan.get('protocol')!='imortal-protected-account-access-candidates-v1':raise ValueError('UNSUPPORTED_ACCOUNT_ACCESS_PLAN')
    for flag in ('enabled','release_approved','production_ready','registration_activated','live_signing_enabled'):
        if plan.get(flag) is not False:raise ValueError('CANDIDATE_PLAN_CANNOT_ACTIVATE')
    rows=plan.get('services')
    if type(rows) is not dict or set(rows)!=set(SPECS):raise ValueError('ALL_ACCOUNT_ACCESS_SERVICES_REQUIRED')
    for service,(module,source_base,tests) in SPECS.items():
        row=rows[service]
        if type(row) is not dict or set(row)!={'inventory','inventory_sha256','acceptance','acceptance_sha256'}:
            raise ValueError('EXACT_SERVICE_SELECTION_REQUIRED')
        documents={}
        for field in ('inventory','acceptance'):
            outputs.relative_name(row[field])
            if not row[field].startswith('artifacts/') or not row[field].endswith('.json'):
                raise ValueError('PUBLIC_ARTIFACT_EVIDENCE_REQUIRED')
            expected=row[field+'_sha256']
            raw=read(row[field])
            if type(expected) is not str or not outputs.HEX.fullmatch(expected) or hashlib.sha256(raw).hexdigest()!=expected:
                raise ValueError('SELECTED_SERVICE_EVIDENCE_CHANGED')
            documents[field]=parse(raw)
        inventory=documents['inventory'];acceptance=documents['acceptance']
        source=source_base+'/'+module+'.py';source_digest=hashlib.sha256(read(source)).hexdigest()
        if inventory.get('source_sha256')!=source_digest:raise ValueError('CURRENT_SERVICE_SOURCE_REQUIRED')
        abi=core_inventory.get('soabi')
        if type(abi) is not str or not abi or inventory.get('soabi')!=abi:raise ValueError('MATCHING_CORE_SERVICE_ABI_REQUIRED')
        name=module+'.'+abi+'.so'
        if (inventory.get('artifact')!=name or inventory.get('cython')!='3.1.4'
                or inventory.get('setuptools')!='80.9.0'):
            raise ValueError('PINNED_SERVICE_TRANSFORMATION_REQUIRED')
        for flag in ('source_free','docstrings_removed','hidden_native_visibility'):
            if inventory.get(flag) is not True:raise ValueError('SOURCE_FREE_SERVICE_REQUIRED')
        for flag in ('release_approved','production_ready','registration_activated','live_signing_enabled',
                     'integrated_with_production_host','hardware_attestation_verified','full_identifier_obfuscation'):
            if inventory.get(flag) is not False:raise ValueError('UNAPPROVED_SERVICE_REQUIRED')
        folder=PurePosixPath(row['inventory']).parent
        outputs.closed_tree(root/str(folder),{name,'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'})
        if PurePosixPath(row['inventory']).name!='inventory.json':raise ValueError('EXACT_SERVICE_INVENTORY_REQUIRED')
        artifact=str(folder/name);artifact_digest=hashlib.sha256(read(artifact,32*1024*1024)).hexdigest()
        if artifact_digest!=inventory.get('artifact_sha256'):raise ValueError('SERVICE_ARTIFACT_CHANGED')
        for flag in ('production_ready','registration_activated','live_signing_enabled','source_fallback'):
            if acceptance.get(flag) is not False:raise ValueError('INVALID_SOFTWARE_ACCEPTANCE_CLAIM')
        if (acceptance.get('passed') is not True or type(acceptance.get('tests_run')) is not int
                or acceptance['tests_run']!=EXPECTED_TESTS[service]):
            raise ValueError('COMPLETE_SERVICE_ACCEPTANCE_REQUIRED')
        for field in ('skipped','failures','errors','expected_failures'):
            if type(acceptance.get(field)) is not int or acceptance[field]!=0:raise ValueError('INCOMPLETE_SERVICE_TESTS')
        expected_tests={name:hashlib.sha256(read(source_base+'/'+name)).hexdigest() for name in tests}
        expected_bindings=dict(inventory_sha256=row['inventory_sha256'],core_inventory_sha256=core_inventory_digest)
        explicit={'sql_admission':('sql-admission','scripts/test-compiled-sql-admission.py'),
                  'recovery_authorization':('recovery-authorization','scripts/test-compiled-recovery-authorization.py')}
        label,runner=explicit[service]
        if acceptance.get('scope')=='explicitly-pinned-compiled-'+label+'-software-only':
            # The newer runner binds complete core sources rather than just test
            # basenames. Do not discard that stronger provenance when packaging.
            if type(acceptance.get('expected_tests')) is not int or acceptance['expected_tests']!=EXPECTED_TESTS[service]:
                raise ValueError('EXACT_SQL_SUITE_REQUIRED')
            sources=core_inventory.get('sources')
            if type(sources) is not dict or not 1<=len(sources)<=256:raise ValueError('BOUNDED_CORE_SOURCE_BINDINGS_REQUIRED')
            inputs={}
            for path,pin in sources.items():
                outputs.relative_name(path)
                if not (path=='components/linux-device-host/host.py' or
                        re.fullmatch(r'components/tee-wallet-custody/imortal_custody/[a-z_][a-z0-9_]*\.py',path)):
                    raise ValueError('PUBLIC_CORE_SOURCE_REQUIRED')
                if hashlib.sha256(read(path)).hexdigest()!=pin:raise ValueError('CURRENT_CORE_SOURCE_REQUIRED')
                inputs[path]=pin
            inputs.update({source_base+'/'+name:pin for name,pin in expected_tests.items()})
            if service=='recovery_authorization':
                for fixture in sorted((root/'components/tee-wallet-custody/tests').glob('*.py')):
                    path=str(fixture.relative_to(root))
                    inputs[path]=hashlib.sha256(read(path)).hexdigest()
            inputs[runner]=hashlib.sha256(read(runner)).hexdigest()
            expected_bindings['input_source_sha256']=inputs
            for flag in ('release_approved','full_identifier_obfuscation','hardware_attestation_verified'):
                if acceptance.get(flag) is not False:raise ValueError('INVALID_SQL_SOFTWARE_CLAIM')
        else:
            runner_digest=hashlib.sha256(read(source_base+'/run_compiled_checks.py')).hexdigest()
            expected_bindings.update(source_sha256=source_digest,artifact_sha256=artifact_digest,
                test_source_sha256=expected_tests,test_runner_sha256=runner_digest)
        if any(acceptance.get(key)!=value for key,value in expected_bindings.items()):
            raise ValueError('SERVICE_TESTS_NOT_BOUND_TO_CURRENT_BYTES')
        selected[service]=dict(artifact=artifact,artifact_sha256=artifact_digest,
            inventory=row['inventory'],acceptance=row['acceptance'],test_count=acceptance['tests_run'])
    return selected,snapshots


def unchanged(root,mail,snapshots):
    for name,digest in snapshots.items():
        if hashlib.sha256(mail.public_file(root,name,32*1024*1024)).hexdigest()!=digest:
            raise ValueError('ACCOUNT_ACCESS_INPUT_CHANGED')
