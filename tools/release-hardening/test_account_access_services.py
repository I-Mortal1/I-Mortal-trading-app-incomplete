"""Synthetic evidence rejection tests, not hardware or deployment acceptance."""
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest


def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

m=load('account_access_services');outputs=load('project_outputs')
sha=lambda raw:hashlib.sha256(raw).hexdigest()

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.core={'soabi':'synthetic-abi'};self.core_sha=sha(b'core fixture')
        self.plan={'protocol':'imortal-protected-account-access-candidates-v1','services':{}}
        for flag in ('enabled','release_approved','production_ready','registration_activated','live_signing_enabled'):self.plan[flag]=False
        for service,(module,base,tests) in m.SPECS.items():
            source=sha(self.write(base+'/'+module+'.py',b'synthetic source'))
            test_map={n:sha(self.write(base+'/'+n,b'synthetic test')) for n in tests}
            runner=sha(self.write(base+'/run_compiled_checks.py',b'synthetic runner'))
            folder='artifacts/'+service;artifact=module+'.synthetic-abi.so'
            artifact_sha=sha(self.write(folder+'/'+artifact,b'synthetic binary, never executed'))
            self.write(folder+'/INCOMPLETE_DO_NOT_DEPLOY.txt',b'unapproved')
            inventory=dict(source_sha256=source,artifact=artifact,artifact_sha256=artifact_sha,soabi='synthetic-abi',cython='3.1.4',setuptools='80.9.0')
            for flag in ('source_free','docstrings_removed','hidden_native_visibility'):inventory[flag]=True
            for flag in ('release_approved','production_ready','registration_activated','live_signing_enabled','integrated_with_production_host','hardware_attestation_verified','full_identifier_obfuscation'):inventory[flag]=False
            inv_path=folder+'/inventory.json';inv_sha=sha(self.write(inv_path,inventory))
            acceptance=dict(passed=True,tests_run=m.EXPECTED_TESTS[service],skipped=0,failures=0,errors=0,expected_failures=0,source_sha256=source,artifact_sha256=artifact_sha,inventory_sha256=inv_sha,core_inventory_sha256=self.core_sha,test_source_sha256=test_map,test_runner_sha256=runner)
            for flag in ('production_ready','registration_activated','live_signing_enabled','source_fallback'):acceptance[flag]=False
            acc_path='artifacts/'+service+'-acceptance.json';acc_sha=sha(self.write(acc_path,acceptance))
            self.plan['services'][service]=dict(inventory=inv_path,inventory_sha256=inv_sha,acceptance=acc_path,acceptance_sha256=acc_sha)
        self.save()
        def read(root,name,limit):
            outputs.relative_name(name);path=root/name
            if path.is_symlink() or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('UNSAFE')
            data=path.read_bytes()
            if len(data)>limit:raise ValueError('OVERSIZE')
            return data
        self.mail=SimpleNamespace(public_file=read)

    def write(self,name,data):
        data=json.dumps(data).encode() if isinstance(data,dict) else data
        path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data);return data
    def save(self):self.write(m.PLAN,self.plan)
    def select(self):return m.select(self.root,self.mail,outputs,self.core,self.core_sha)
    def mutate(self,field,key,value):
        row=self.plan['services']['sql_admission'];name=row[field];doc=json.loads((self.root/name).read_bytes());doc[key]=value
        row[field+'_sha256']=sha(self.write(name,doc));self.save()
    def test_complete_candidates_are_selected_without_authority(self):
        selected,snapshots=self.select();self.assertEqual(set(selected),set(m.SPECS));m.unchanged(self.root,self.mail,snapshots)
    def test_missing_service(self):
        del self.plan['services']['sql_admission'];self.save()
        with self.assertRaises(ValueError):self.select()
    def test_activation_denied(self):
        for value in (True,0,None):
            with self.subTest(value=value):
                self.plan['enabled']=value;self.save()
                with self.assertRaises(ValueError):self.select()
    def test_source_change_denied(self):
        self.write('components/protected-sql-admission/admission.py',b'changed')
        with self.assertRaises(ValueError):self.select()
    def test_artifact_change_denied(self):
        self.write('artifacts/sql_admission/admission.synthetic-abi.so',b'changed')
        with self.assertRaises(ValueError):self.select()
    def test_abi_mismatch(self):
        self.mutate('inventory','soabi','wrong')
        with self.assertRaises(ValueError):self.select()
    def test_test_counts_and_status_denied(self):
        for key,value in (('tests_run',29),('skipped',1),('failures',1),('errors',1),('expected_failures',1),('skipped',False),('passed',False),('source_fallback',True)):
            with self.subTest(key=key,value=value):
                self.mutate('acceptance',key,value)
                with self.assertRaises(ValueError):self.select()
                self.mutate('acceptance',key,True if key=='passed' else False if key=='source_fallback' else 33 if key=='tests_run' else 0)
    def test_previous_sql_count_and_partial_or_inflated_counts_denied(self):
        for count in (30,32,34,True):
            with self.subTest(count=count):
                self.mutate('acceptance','tests_run',count)
                with self.assertRaisesRegex(ValueError,'COMPLETE_SERVICE_ACCEPTANCE_REQUIRED'):self.select()
        self.mutate('acceptance','tests_run',33)
        self.assertEqual(self.select()[0]['sql_admission']['test_count'],33)
    def test_recovery_count_is_independent_from_sql(self):
        row=self.plan['services']['recovery_authorization'];name=row['acceptance']
        original=(self.root/name).read_bytes();document=json.loads(original)
        document['tests_run']=33
        row['acceptance_sha256']=sha(self.write(name,document));self.save()
        with self.assertRaisesRegex(ValueError,'COMPLETE_SERVICE_ACCEPTANCE_REQUIRED'):self.select()
        row['acceptance_sha256']=sha(self.write(name,original));self.save()
        self.assertEqual(self.select()[0]['recovery_authorization']['test_count'],30)
    def explicit_sql(self):
        core_path='components/tee-wallet-custody/imortal_custody/fixture.py'
        self.core['sources']={core_path:sha(self.write(core_path,b'public core fixture'))}
        runner='scripts/test-compiled-sql-admission.py';runner_pin=sha(self.write(runner,b'public runner fixture'))
        row=self.plan['services']['sql_admission'];doc=json.loads((self.root/row['acceptance']).read_bytes())
        test_pin=doc['test_source_sha256']['test_admission.py']
        for name in ('source_sha256','artifact_sha256','test_source_sha256','test_runner_sha256'):del doc[name]
        doc.update(scope='explicitly-pinned-compiled-sql-admission-software-only',expected_tests=33,
            input_source_sha256={**self.core['sources'],'components/protected-sql-admission/test_admission.py':test_pin,runner:runner_pin},
            release_approved=False,hardware_attestation_verified=False,full_identifier_obfuscation=False)
        row['acceptance_sha256']=sha(self.write(row['acceptance'],doc));self.save()
    def test_current_sql_report_format_preserves_full_source_bindings(self):
        self.explicit_sql();self.assertEqual(self.select()[0]['sql_admission']['test_count'],33)
        self.write('components/tee-wallet-custody/imortal_custody/fixture.py',b'changed')
        with self.assertRaisesRegex(ValueError,'CURRENT_CORE_SOURCE_REQUIRED'):self.select()
    def test_current_sql_report_missing_or_extra_source_bindings_denied(self):
        self.explicit_sql();row=self.plan['services']['sql_admission'];original=(self.root/row['acceptance']).read_bytes()
        for field,value in (('input_source_sha256',{}),('expected_tests',30),('release_approved',True)):
            self.mutate('acceptance',field,value)
            with self.assertRaises(ValueError):self.select()
            row['acceptance_sha256']=sha(self.write(row['acceptance'],original));self.save()
        doc=json.loads(original);doc['input_source_sha256']['../unrelated']='0'*64
        row['acceptance_sha256']=sha(self.write(row['acceptance'],doc));self.save()
        with self.assertRaisesRegex(ValueError,'SERVICE_TESTS_NOT_BOUND_TO_CURRENT_BYTES'):self.select()
    def test_current_recovery_report_binds_fixture_sources(self):
        self.explicit_sql()
        fixture='components/tee-wallet-custody/tests/test_fixture.py'
        fixture_pin=sha(self.write(fixture,b'synthetic linked device fixture'))
        runner='scripts/test-compiled-recovery-authorization.py'
        runner_pin=sha(self.write(runner,b'synthetic recovery runner'))
        row=self.plan['services']['recovery_authorization']
        doc=json.loads((self.root/row['acceptance']).read_bytes())
        inputs={**self.core['sources'],fixture:fixture_pin,runner:runner_pin}
        inputs.update({'components/protected-account-recovery/'+name:pin for name,pin in doc['test_source_sha256'].items()})
        doc.update(scope='explicitly-pinned-compiled-recovery-authorization-software-only',expected_tests=30,
            input_source_sha256=inputs,release_approved=False,hardware_attestation_verified=False,full_identifier_obfuscation=False)
        row['acceptance_sha256']=sha(self.write(row['acceptance'],doc));self.save()
        self.assertEqual(self.select()[0]['recovery_authorization']['test_count'],30)
        self.write(fixture,b'changed fixture')
        with self.assertRaisesRegex(ValueError,'SERVICE_TESTS_NOT_BOUND_TO_CURRENT_BYTES'):self.select()

    def test_acceptance_bindings_denied(self):
        row=self.plan['services']['sql_admission'];original=(self.root/row['acceptance']).read_bytes()
        for key in ('source_sha256','artifact_sha256','inventory_sha256','core_inventory_sha256','test_source_sha256','test_runner_sha256'):
            with self.subTest(key=key):
                self.mutate('acceptance',key,'wrong')
                with self.assertRaises(ValueError):self.select()
                row['acceptance_sha256']=sha(self.write(row['acceptance'],original));self.save()
    def test_hidden_source_rejected(self):
        self.write('artifacts/sql_admission/leaked.py',b'private')
        with self.assertRaises(ValueError):self.select()
    def test_duplicate_json_field(self):
        raw=(self.root/m.PLAN).read_bytes();self.write(m.PLAN,raw[:-1]+b',"enabled":false}')
        with self.assertRaises(ValueError):self.select()
    def test_snapshot_changes_rejected(self):
        _,snapshots=self.select();self.write('components/protected-sql-admission/test_admission.py',b'changed')
        with self.assertRaises(ValueError):m.unchanged(self.root,self.mail,snapshots)
    def test_path_escape_rejected(self):
        self.plan['services']['sql_admission']['acceptance']='../outside.json';self.save()
        with self.assertRaises(ValueError):self.select()
    def test_evidence_digest_change_rejected(self):
        self.plan['services']['sql_admission']['acceptance_sha256']='0'*64;self.save()
        with self.assertRaises(ValueError):self.select()
    def test_symlink_rejected(self):
        path=self.root/'artifacts/sql_admission/admission.synthetic-abi.so';path.unlink();path.symlink_to(self.root/'components/protected-sql-admission/admission.py')
        with self.assertRaises(ValueError):self.select()

if __name__=='__main__':unittest.main()
