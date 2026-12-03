import hashlib
import importlib.util
import json
import shutil
from pathlib import Path
import tempfile
import sys
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('rollout',Path(__file__).with_name('prepare-authority-rollout.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'deployment/production-completion'))
try:from native_store_catalog_test_fixture import populate as populate_store_catalog
finally:sys.path.pop(0)

class RolloutTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory();self.addCleanup(self.temporary.cleanup);self.root=Path(self.temporary.name).resolve()
        populate_store_catalog(self.root)
        for path in (*module.CUSTODY_PLANS,module.JIT_POLICY):
            self.put(path,(Path(__file__).resolve().parents[1]/path).read_bytes())
        self.cloud='artifacts/cloud.json';self.wallet='artifacts/wallet.json'
        self.put('artifacts/image.squashfs',b'public image');self.put('artifacts/manifest.json',b'{}');self.put('artifacts/factory/provider-factory.a',b'public archive');self.put('artifacts/review.txt',b'not approved')
        self.source='components/tee-secret-runtime/provider_factory.c';self.put(self.source,b'public source')
        self.write('artifacts/factory/verification.json',dict(production_ready=False,live_signing_enabled=False,static_analysis_passed=True,two_builds_identical=True,source_sha256={self.source:self.hash(self.source)},archive_sha256=self.hash('artifacts/factory/provider-factory.a')))
        self.write(module.PLANS['runtime'],dict(enabled=False,production_ready=False,live_signing_enabled=False,image='artifacts/image.squashfs',image_sha256=self.hash('artifacts/image.squashfs'),manifest='artifacts/manifest.json',manifest_sha256=self.hash('artifacts/manifest.json')))
        self.write(module.PLANS['factory'],dict(enabled=False,production_ready=False,live_signing_enabled=False,candidate_report='artifacts/factory/verification.json',candidate_report_sha256=self.hash('artifacts/factory/verification.json'),software_review='artifacts/review.txt',software_review_sha256=self.hash('artifacts/review.txt')))
        self.write(module.PLANS['trust'],json.loads((Path(__file__).resolve().parents[1]/module.PLANS['trust']).read_text()));self.write(module.PLANS['services'],json.loads((Path(__file__).resolve().parents[1]/module.PLANS['services']).read_text()))
        containment=json.loads((Path(__file__).resolve().parents[1]/module.PLANS['containment']).read_text())
        self.write(module.PLANS['containment'],containment)
        self.write(module.PLANS['budget'],json.loads((Path(__file__).resolve().parents[1]/module.PLANS['budget']).read_text()))
        self.put(module.PROJECT_BUDGET, (Path(__file__).resolve().parents[1]/module.PROJECT_BUDGET).read_bytes())
        self.write(module.PLANS['control'],dict(protocol='imortal-operator-control-pending-v1',project=module.PROJECT,enabled=False,release_approved=False,production_ready=False,live_signing_enabled=False,credential_enrollment_enabled=False,independent_control_accepted=False,automatic_iam_mutations_allowed=False,observation_is_approval=False,operator_mfa_acceptance_established=False,guest_credential_absence_verified=False,audit_report=None,audit_report_sha256=None))
        self.write(self.cloud,dict(project=module.PROJECT,scope='fixed-public-authority-cloud-inventory-not-effective-authorization',production_ready=False,live_signing_enabled=False,cloud_resources_modified=False,credentials_collected=False,observations={name:{'available':True,'data':[]} for name in ('instances','service_accounts','authority_network')}))
        self.write(self.wallet,dict(project=module.PROJECT,scope='read-only-configuration-and-public-key-observation',production_authorized=False,live_signing_enabled=False,credential_enrolled=False,guest={'services':[]}))
        self.write(module.PLANS['native_provider_host'],json.loads((Path(__file__).resolve().parents[1]/module.PLANS['native_provider_host']).read_text()))
        checkout=Path(__file__).resolve().parents[1]
        for name in module.BROKER_PENDING_SPECS:
            self.write(module.PLANS[name],json.loads((checkout/module.PLANS[name]).read_text()))
        topology=json.loads((checkout/module.PLANS['broker_topology']).read_text())
        self.put(topology['design_document'],(checkout/topology['design_document']).read_bytes())
        hardening=json.loads((checkout/module.PLANS['replay_hardening']).read_text())
        for source in module.PROVIDER_POLICY_SOURCES:self.put(source,(Path(__file__).resolve().parents[1]/source).read_bytes())
        self.replay_fixture()
        self.hsm_fixture()
        self.host_review_fixture()
        # Unit fixtures remain synthetic, unexecuted and production-denied.
        # Bind this fixture's bytes, not real workspace acceptance reports.
        for source in module.REPLAY_HARDENING_REQUIRED_SOURCES:
            if not (self.root/source).exists():self.put(source,b'public hardening fixture')
        self.write(hardening['evidence'],dict(public_synthetic_fixture_only=True,
            production_ready=False,live_signing_enabled=False,
            source_sha256={source:self.hash(source) for source in module.REPLAY_HARDENING_REQUIRED_SOURCES}))
        hardening['evidence_sha256']=self.hash(hardening['evidence'])
        self.write(module.PLANS['replay_hardening'],hardening)
        layout=json.loads((Path(__file__).resolve().parents[1]/module.PLANS['handoff_layout']).read_text())
        for source in module.HANDOFF_SOURCES:
            if not (self.root/source).exists():self.put(source,b'public layout fixture')
        layout['source_sha256']={source:self.hash(source) for source in module.HANDOFF_SOURCES}
        self.write(module.PLANS['handoff_layout'],layout)
    def put(self,path,value):
        target=self.root/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(value)
    def write(self,path,value):self.put(path,json.dumps(value).encode())
    def hash(self,path):return hashlib.sha256((self.root/path).read_bytes()).hexdigest()
    def edit(self,path,**values):
        value=json.loads((self.root/path).read_text());value.update(values);self.write(path,value)
    def run_preflight(self):return module.prepare(self.root,self.cloud,self.wallet)
    def test_original_key_signing_export_or_missing_policy_denies(self):
        for path in module.CUSTODY_PLANS:
            original=json.loads((self.root/path).read_bytes())
            for field in ('original_registration_key_any_signing_allowed','original_registration_key_authentication_or_possession_signing_allowed','original_registration_key_export_including_wrapped_backup_or_shares_allowed','original_registration_key_may_be_enrolled_as_signing_key'):
                for value in (True,0,None):
                    changed=dict(original);changed[field]=value;self.write(path,changed)
                    with self.subTest(path=path,field=field,value=value),self.assertRaises(module.PreflightError):self.run_preflight()
            changed=dict(original);changed.pop('mandatory_signing_policy');self.write(path,changed)
            with self.assertRaises(module.PreflightError):self.run_preflight()
            self.write(path,original)
    def test_missing_platform_or_jit_binding_denies(self):
        path=module.CUSTODY_PLANS[0];original=json.loads((self.root/path).read_bytes())
        changed=dict(original);changed['mandatory_policy_applies_to']=changed['mandatory_policy_applies_to'][:-1];self.write(path,changed)
        with self.assertRaises(module.PreflightError):self.run_preflight()
        self.write(path,original)
        policy=json.loads((self.root/module.JIT_POLICY).read_bytes());policy['required_bindings'].remove('consent');self.write(module.JIT_POLICY,policy)
        with self.assertRaises(module.PreflightError):self.run_preflight()
    def test_private_fetch_wildcard_or_invalid_jit_lifetime_denies(self):
        original=json.loads((self.root/module.JIT_POLICY).read_bytes())
        for field,value in (('jit_private_key_fetch_allowed',True),('namespace_is_blanket_permission',True),('maximum_capability_lifetime_seconds',True),('maximum_capability_lifetime_seconds',61)):
            changed=dict(original);changed[field]=value;self.write(module.JIT_POLICY,changed)
            with self.subTest(field=field,value=value),self.assertRaises(module.PreflightError):self.run_preflight()
        self.write(module.JIT_POLICY,original)
    def test_evidence_unknown_field_numeric_overflow_rejected(self):
        raw=(self.root/self.cloud).read_bytes()
        self.put(self.cloud,raw[:-1]+b',"untrusted_advisory":1e999}')
        with self.assertRaisesRegex(module.PreflightError,'NONFINITE_JSON'):self.run_preflight()
    def test_evidence_deep_unknown_field_rejected(self):
        raw=(self.root/self.cloud).read_bytes()
        self.put(self.cloud,raw[:-1]+b',"untrusted_advisory":'+b'['*1000+b'0'+b']'*1000+b'}')
        with self.assertRaisesRegex(module.PreflightError,'JSON_NESTING_LIMIT'):self.run_preflight()
    def renewed_fixture(self):
        for original,target in zip(module._replay.PLANS,module.RENEWED_REPLAY_PLANS):
            self.put(target,(self.root/original).read_bytes())
        result=module._replay.validate(self.root,plans=module.RENEWED_REPLAY_PLANS)
        paths=[]
        for host in ('windows','linux'):
            path='artifacts/renewed-pair-'+host+'.json';paths.append(path)
            self.write(path,dict(result,operator_host=host,tests_passed=26,tests_skipped=0,
                checker_source_sha256={n:self.hash(n) for n in self.checker_sources}))
        runtime=json.loads((self.root/module.PLANS['replay']).read_text())
        runtime.update(native_candidate_plan=module.RENEWED_REPLAY_PLANS[0],
            go_candidate_plan=module.RENEWED_REPLAY_PLANS[1],pair_evidence=paths)
        self.write(module.RENEWED_RUNTIME_PLAN,runtime)
        self.put(module.RENEWED_HANDOFF_PLAN,(self.root/module.PLANS['handoff_layout']).read_bytes())
    def deadline_fixture(self):
        for original,target in zip(module._replay.PLANS,module.DEADLINE_REPLAY_PLANS):
            self.put(target,(self.root/original).read_bytes())
        checkout=Path(__file__).resolve().parents[1]
        self.deadline_checker_sources=[module.DEADLINE_PAIR_PRODUCER,*self.checker_sources[1:]]
        self.put(module.DEADLINE_PAIR_PRODUCER,(checkout/module.DEADLINE_PAIR_PRODUCER).read_bytes())
        pair=module._replay.validate(self.root,plans=module.DEADLINE_REPLAY_PLANS)
        self.deadline_pair_reports=[]
        for host in ('windows','linux'):
            name='artifacts/deadline-pair-'+host+'.json';self.deadline_pair_reports.append(name)
            self.write(name,dict(pair,operator_host=host,tests_passed=26,tests_skipped=0,
                canonical_rollout_selection_changed=False,
                checker_source_sha256={n:self.hash(n) for n in self.deadline_checker_sources}))
        runtime=json.loads((self.root/module.PLANS['replay']).read_text())
        runtime.update(native_candidate_plan=module.DEADLINE_REPLAY_PLANS[0],
            go_candidate_plan=module.DEADLINE_REPLAY_PLANS[1],pair_evidence=self.deadline_pair_reports)
        self.write(module.DEADLINE_RUNTIME_PLAN,runtime)
        self.put(module.DEADLINE_HANDOFF_PLAN,(self.root/module.PLANS['handoff_layout']).read_bytes())
        hardening=json.loads((self.root/module.PLANS['replay_hardening']).read_text())
        self.put(module.DEADLINE_HARDENING_EVIDENCE,(self.root/hardening['evidence']).read_bytes())
        hardening.update(evidence=module.DEADLINE_HARDENING_EVIDENCE,
                         evidence_sha256=self.hash(module.DEADLINE_HARDENING_EVIDENCE))
        self.write(module.DEADLINE_HARDENING_PLAN,hardening)
    def callback_fixture(self):
        self.deadline_fixture()
        self.put(module.CALLBACK_REPLAY_PLANS[0],(self.root/module._replay.PLANS[0]).read_bytes())
        checkout=Path(__file__).resolve().parents[1]
        self.put(module.CALLBACK_PAIR_PRODUCER,(checkout/module.CALLBACK_PAIR_PRODUCER).read_bytes())
        pair=module._replay.validate(self.root,plans=module.CALLBACK_REPLAY_PLANS)
        self.callback_reports=[]
        sources=[module.CALLBACK_PAIR_PRODUCER,*self.checker_sources[1:]]
        for host in ('windows','linux'):
            name='artifacts/callback-pair-'+host+'.json';self.callback_reports.append(name)
            self.write(name,dict(pair,operator_host=host,tests_passed=26,tests_skipped=0,
                canonical_rollout_selection_changed=False,checker_source_sha256={n:self.hash(n) for n in sources}))
        runtime=json.loads((self.root/module.DEADLINE_RUNTIME_PLAN).read_text())
        runtime.update(native_candidate_plan=module.CALLBACK_REPLAY_PLANS[0],pair_evidence=self.callback_reports)
        self.write(module.CALLBACK_RUNTIME_PLAN,runtime)
    def test_callback_mode_is_read_only_and_still_denied(self):
        self.callback_fixture()
        old={p:self.hash(p) for p in (*module._replay.PLANS,module.PLANS['replay'],module.PLANS['handoff_layout'])}
        result=module.prepare(self.root,self.cloud,self.wallet,callback_replay=True)
        self.assertTrue(result['callback_replay_build_inputs_checked'])
        for flag in ('canonical_rollout_selection_changed','production_ready','automatic_deployment_allowed','credential_enrollment_enabled','live_signing_enabled','deadline_replay_build_inputs_checked'):
            self.assertIs(result[flag],False)
        for path,pin in old.items():self.assertEqual(self.hash(path),pin)
        self.assertIn('NATIVE_BROKER_AUTHENTICATED_CLOCK_AND_CURRENT_PORTS_REQUIRED',result['blockers'])
    def test_callback_mode_exact_boolean_required(self):
        for value in (None,0,1,'true'):
            with self.subTest(value=value),self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,callback_replay=value)
    def test_callback_mode_is_exclusive(self):
        for other in ('renewed_replay','deadline_replay'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,callback_replay=True,**{other:True})
    def test_callback_record_missing_has_no_fallback(self):
        self.callback_fixture();(self.root/module.CALLBACK_RUNTIME_PLAN).unlink()
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,callback_replay=True)
    def test_callback_exact_pair_required(self):
        self.callback_fixture();self.edit(module.CALLBACK_RUNTIME_PLAN,native_candidate_plan=module.DEADLINE_REPLAY_PLANS[0])
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,callback_replay=True)
    def test_callback_self_approval_denied(self):
        self.callback_fixture();self.edit(module.CALLBACK_RUNTIME_PLAN,production_installation_allowed=True)
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,callback_replay=True)
    def test_callback_wrong_producer_denied(self):
        self.callback_fixture();self.edit(self.callback_reports[0],checker_source_sha256={n:self.hash(n) for n in self.deadline_checker_sources})
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,callback_replay=True)
    def test_callback_cannot_hide_handoff_drift(self):
        self.callback_fixture();self.put(module.HANDOFF_SOURCES[0],b'changed public fixture')
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,callback_replay=True)
    def test_default_does_not_select_callback(self):
        self.callback_fixture();result=self.run_preflight()
        self.assertIs(result['callback_replay_build_inputs_checked'],False)
        self.assertNotIn(module.CALLBACK_RUNTIME_PLAN,result['input_sha256'])
    def currentness_fixture(self):
        self.callback_fixture()
        self.put(module.CURRENTNESS_REPLAY_PLANS[0],(self.root/module._replay.PLANS[0]).read_bytes())
        checkout=Path(__file__).resolve().parents[1]
        self.put(module.CURRENTNESS_PAIR_PRODUCER,(checkout/module.CURRENTNESS_PAIR_PRODUCER).read_bytes())
        pair=module._replay.validate(self.root,plans=module.CURRENTNESS_REPLAY_PLANS)
        self.currentness_reports=[]
        sources=[module.CURRENTNESS_PAIR_PRODUCER,*self.checker_sources[1:]]
        for host in ('windows','linux'):
            name='artifacts/currentness-pair-'+host+'.json';self.currentness_reports.append(name)
            self.write(name,dict(pair,operator_host=host,tests_passed=26,tests_skipped=0,
                canonical_rollout_selection_changed=False,checker_source_sha256={n:self.hash(n) for n in sources}))
        runtime=json.loads((self.root/module.CALLBACK_RUNTIME_PLAN).read_text())
        runtime.update(native_candidate_plan=module.CURRENTNESS_REPLAY_PLANS[0],pair_evidence=self.currentness_reports)
        self.write(module.CURRENTNESS_RUNTIME_PLAN,runtime)
        hardening=json.loads((self.root/module.DEADLINE_HARDENING_PLAN).read_text())
        self.put(module.CURRENTNESS_HARDENING_EVIDENCE,(self.root/hardening['evidence']).read_bytes())
        hardening.update(title='I_Mortal currentness deadline replay hardening pending acceptance',
            evidence=module.CURRENTNESS_HARDENING_EVIDENCE,evidence_sha256=self.hash(module.CURRENTNESS_HARDENING_EVIDENCE),selected_for_rollout_preflight=False)
        self.write(module.CURRENTNESS_HARDENING_PLAN,hardening)
    def currentness_check(self):return module.prepare(self.root,self.cloud,self.wallet,currentness_replay=True)
    def hardened_fixture(self):
        self.currentness_fixture()
        self.put(module.HARDENED_REPLAY_PLANS[0],(self.root/module.CURRENTNESS_REPLAY_PLANS[0]).read_bytes())
        checkout=Path(__file__).resolve().parents[1]
        self.put(module.HARDENED_PAIR_PRODUCER,(checkout/module.HARDENED_PAIR_PRODUCER).read_bytes())
        pair=module._replay.validate(self.root,plans=module.HARDENED_REPLAY_PLANS)
        sources=[module.HARDENED_PAIR_PRODUCER,*self.checker_sources[1:]]
        self.hardened_reports=[]
        for host in ('windows','linux'):
            name='artifacts/hardened-pair-'+host+'.json';self.hardened_reports.append(name)
            self.write(name,dict(pair,operator_host=host,tests_passed=26,tests_skipped=0,
                canonical_rollout_selection_changed=False,checker_source_sha256={n:self.hash(n) for n in sources}))
        runtime=json.loads((self.root/module.CURRENTNESS_RUNTIME_PLAN).read_text())
        runtime.update(native_candidate_plan=module.HARDENED_REPLAY_PLANS[0],pair_evidence=self.hardened_reports)
        self.write(module.HARDENED_RUNTIME_PLAN,runtime)
    def hardened_check(self):return module.prepare(self.root,self.cloud,self.wallet,hardened_replay=True)
    def test_hardened_read_only(self):
        self.hardened_fixture();result=self.hardened_check()
        self.assertTrue(result['hardened_replay_build_inputs_checked'])
        for name in ('canonical_rollout_selection_changed','production_ready','automatic_deployment_allowed','credential_enrollment_enabled','live_signing_enabled','currentness_replay_build_inputs_checked'):
            self.assertIs(result[name],False)
    def test_hardened_exact_boolean(self):
        for value in (0,1,None,'true'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,hardened_replay=value)
    def test_hardened_exclusive(self):
        for mode in ('renewed_replay','deadline_replay','callback_replay','currentness_replay'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,hardened_replay=True,**{mode:True})
    def test_hardened_no_runtime_fallback(self):
        self.hardened_fixture();(self.root/module.HARDENED_RUNTIME_PLAN).unlink()
        with self.assertRaises(module.PreflightError):self.hardened_check()
    def test_hardened_wrong_pair(self):
        self.hardened_fixture();self.edit(module.HARDENED_RUNTIME_PLAN,native_candidate_plan=module.CURRENTNESS_REPLAY_PLANS[0])
        with self.assertRaises(module.PreflightError):self.hardened_check()
    def test_hardened_no_self_approval(self):
        self.hardened_fixture();self.edit(module.HARDENED_RUNTIME_PLAN,production_installation_allowed=True)
        with self.assertRaises(module.PreflightError):self.hardened_check()
    def test_hardened_receipt_no_selection(self):
        self.hardened_fixture();self.edit(self.hardened_reports[0],canonical_rollout_selection_changed=True)
        with self.assertRaises(module.PreflightError):self.hardened_check()
    def test_hardened_default_isolation(self):
        self.hardened_fixture();result=self.run_preflight()
        self.assertFalse(result['hardened_replay_build_inputs_checked'])
        self.assertNotIn(module.HARDENED_RUNTIME_PLAN,result['input_sha256'])
    def reply_fixture(self):
        self.currentness_fixture()
        self.put(module.REPLY_REPLAY_PLANS[0],(self.root/module.CURRENTNESS_REPLAY_PLANS[0]).read_bytes())
        checkout=Path(__file__).resolve().parents[1]
        self.put(module.REPLY_PAIR_PRODUCER,(checkout/module.REPLY_PAIR_PRODUCER).read_bytes())
        pair=module._replay.validate(self.root,plans=module.REPLY_REPLAY_PLANS)
        sources=[module.REPLY_PAIR_PRODUCER,*self.checker_sources[1:]]
        self.reply_reports=[]
        for host in ('windows','linux'):
            name='artifacts/reply-pair-'+host+'.json';self.reply_reports.append(name)
            self.write(name,dict(pair,operator_host=host,tests_passed=26,tests_skipped=0,
                canonical_rollout_selection_changed=False,checker_source_sha256={n:self.hash(n) for n in sources}))
        runtime=json.loads((self.root/module.CURRENTNESS_RUNTIME_PLAN).read_text())
        runtime.update(native_candidate_plan=module.REPLY_REPLAY_PLANS[0],pair_evidence=self.reply_reports)
        self.write(module.REPLY_RUNTIME_PLAN,runtime)
    def reply_check(self):return module.prepare(self.root,self.cloud,self.wallet,reply_replay=True)
    def test_reply_read_only(self):
        self.reply_fixture();result=self.reply_check()
        self.assertTrue(result['reply_replay_build_inputs_checked'])
        for name in ('canonical_rollout_selection_changed','production_ready','automatic_deployment_allowed','credential_enrollment_enabled','live_signing_enabled','currentness_replay_build_inputs_checked'):
            self.assertIs(result[name],False)
    def authority_v2_fixture(self):
        # Mock only the separately tested V2 component boundary. This tests
        # orchestration of public metadata, never production acceptance.
        self.currentness_fixture();checkout=Path(__file__).resolve().parents[1]
        for source in module.AUTHORITY_V2_CHECKER_SOURCES:self.put(source,(checkout/source).read_bytes())
        current_go=json.loads((self.root/module.CURRENTNESS_REPLAY_PLANS[1]).read_text())
        review=(self.root/current_go['software_evidence']).read_bytes()
        go=json.loads((checkout/module.AUTHORITY_V2_PAIR_PLANS[1]).read_text())
        self.write(module.AUTHORITY_V2_PAIR_PLANS[1],go);self.put(go['software_evidence'],review)
        self.put(module.AUTHORITY_V2_PAIR_PLANS[0],(checkout/module.AUTHORITY_V2_PAIR_PLANS[0]).read_bytes())
        self.authority_v2_result=dict(pair_integrity_consistent=True,input_sha256={self.source:self.hash(self.source)},
            native_file_records=1350,replay_archive_files=97,authority_dependency_archives=193,shared_dependency_archives=96,shared_source_inputs=25,
            canonical_rollout_selection_changed=False,production_installation_allowed=False,independent_service_deployment_accepted=False,contained_execution_accepted=False,
            all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        self.authority_v2_reports=[]
        for host in ('windows','linux'):
            name='artifacts/v2-pair-'+host+'.json';self.authority_v2_reports.append(name)
            self.write(name,dict(self.authority_v2_result,host=host,tests_passed=18,tests_skipped=0,
                checker_source_sha256={n:self.hash(n) for n in module.AUTHORITY_V2_CHECKER_SOURCES}))
        runtime=json.loads((self.root/module.CURRENTNESS_RUNTIME_PLAN).read_text())
        runtime.update(native_candidate_plan=module.AUTHORITY_V2_PAIR_PLANS[0],pair_evidence=self.authority_v2_reports)
        self.write(module.AUTHORITY_V2_RUNTIME_PLAN,runtime)
        patch=mock.patch.object(module._authority_v2,'validate',return_value=self.authority_v2_result)
        self.v2_mock=patch.start();self.addCleanup(patch.stop)
    def authority_v2_check(self):return module.prepare(self.root,self.cloud,self.wallet,authority_v2=True)
    def test_authority_v2_read_only(self):
        self.authority_v2_fixture();r=self.authority_v2_check();self.assertTrue(r['authority_v2_build_inputs_checked']);self.v2_mock.assert_called_once_with(self.root)
        for n in ('production_ready','live_signing_enabled','credential_enrollment_enabled','canonical_rollout_selection_changed','automatic_deployment_allowed'):self.assertIs(r[n],False)
    def test_authority_v2_exact_boolean(self):
        for value in (0,1,None,'true'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,authority_v2=value)
    def test_authority_v2_exclusive(self):
        for mode in ('renewed_replay','deadline_replay','callback_replay','currentness_replay','hardened_replay','reply_replay'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,authority_v2=True,**{mode:True})
    def test_authority_v2_missing_runtime_no_fallback(self):
        self.authority_v2_fixture();(self.root/module.AUTHORITY_V2_RUNTIME_PLAN).unlink()
        with self.assertRaises(module.PreflightError):self.authority_v2_check()
    def test_authority_v2_native_plan_cannot_self_approve(self):
        self.authority_v2_fixture();self.edit(module.AUTHORITY_V2_PAIR_PLANS[0],selected_for_rollout=True)
        with self.assertRaises(module.PreflightError):self.authority_v2_check()
    def test_authority_v2_go_binding(self):
        self.authority_v2_fixture();self.edit(module.AUTHORITY_V2_PAIR_PLANS[1],image_sha256='0'*64)
        with self.assertRaises(module.PreflightError):self.authority_v2_check()
    def test_authority_v2_receipt_cannot_select(self):
        self.authority_v2_fixture();self.edit(self.authority_v2_reports[0],canonical_rollout_selection_changed=True)
        with self.assertRaises(module.PreflightError):self.authority_v2_check()
    def test_authority_v2_default_isolation(self):
        self.authority_v2_fixture();r=self.run_preflight();self.assertFalse(r['authority_v2_build_inputs_checked']);self.v2_mock.assert_not_called()
    def test_authority_v2_legacy_receipt_rejected(self):
        self.authority_v2_fixture();d=json.loads((self.root/self.authority_v2_reports[0]).read_text());d.pop('pair_integrity_consistent');d['candidate_pair_integrity_consistent']=True;self.write(self.authority_v2_reports[0],d)
        with self.assertRaises(module.PreflightError):self.authority_v2_check()
    def test_authority_v2_exact_counts(self):
        self.authority_v2_fixture();self.authority_v2_result['native_file_records']=1157
        with self.assertRaisesRegex(module.PreflightError,'EXACT_V2_PAIR_COUNTS_REQUIRED'):self.authority_v2_check()
    def test_authority_v2_platform_integer_not_false(self):
        self.authority_v2_fixture();plan=json.loads((self.root/module.AUTHORITY_V2_PAIR_PLANS[0]).read_text());plan['platform_acceptance']['ios']=0;self.write(module.AUTHORITY_V2_PAIR_PLANS[0],plan)
        with self.assertRaises(module.PreflightError):self.authority_v2_check()
    def test_authority_v2_go_self_approval(self):
        self.authority_v2_fixture();self.edit(module.AUTHORITY_V2_PAIR_PLANS[1],all_five_platforms_accepted=True)
        with self.assertRaises(module.PreflightError):self.authority_v2_check()
    def test_authority_v2_result_cannot_claim_containment(self):
        self.authority_v2_fixture();self.authority_v2_result['contained_execution_accepted']=True
        with self.assertRaisesRegex(module.PreflightError,'V2_INTEGRITY_CANNOT_GRANT_APPROVAL'):self.authority_v2_check()
    def terminal_budget_fixture(self):
        # Mock only the separately tested V2 component boundary. This tests
        # orchestration of public metadata, never production acceptance.
        self.currentness_fixture();checkout=Path(__file__).resolve().parents[1]
        for source in module.TERMINAL_BUDGET_CHECKER_SOURCES:self.put(source,(checkout/source).read_bytes())
        current_go=json.loads((self.root/module.CURRENTNESS_REPLAY_PLANS[1]).read_text())
        review=(self.root/current_go['software_evidence']).read_bytes()
        go=json.loads((checkout/module.TERMINAL_BUDGET_PAIR_PLANS[1]).read_text())
        self.write(module.TERMINAL_BUDGET_PAIR_PLANS[1],go);self.put(go['software_evidence'],review)
        self.put(module.TERMINAL_BUDGET_PAIR_PLANS[0],(checkout/module.TERMINAL_BUDGET_PAIR_PLANS[0]).read_bytes())
        self.terminal_budget_result=dict(pair_integrity_consistent=True,input_sha256={self.source:self.hash(self.source)},
            native_file_records=1350,replay_archive_files=97,authority_dependency_archives=193,shared_dependency_archives=96,shared_source_inputs=25,
            canonical_rollout_selection_changed=False,production_installation_allowed=False,independent_service_deployment_accepted=False,contained_execution_accepted=False,
            all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        self.terminal_budget_reports=[]
        for host in ('windows','linux'):
            name='artifacts/v2-pair-'+host+'.json';self.terminal_budget_reports.append(name)
            self.write(name,dict(self.terminal_budget_result,host=host,tests_passed=47,tests_skipped=0,
                checker_source_sha256={n:self.hash(n) for n in module.TERMINAL_BUDGET_CHECKER_SOURCES}))
        runtime=json.loads((self.root/module.CURRENTNESS_RUNTIME_PLAN).read_text())
        runtime.update(native_candidate_plan=module.TERMINAL_BUDGET_PAIR_PLANS[0],pair_evidence=self.terminal_budget_reports)
        self.write(module.TERMINAL_BUDGET_RUNTIME_PLAN,runtime)
        patch=mock.patch.object(module._terminal_budget,'validate',return_value=self.terminal_budget_result)
        self.v2_mock=patch.start();self.addCleanup(patch.stop)
    def terminal_budget_check(self):return module.prepare(self.root,self.cloud,self.wallet,terminal_budget=True)
    def test_terminal_budget_read_only(self):
        self.terminal_budget_fixture();r=self.terminal_budget_check();self.assertTrue(r['terminal_budget_build_inputs_checked']);self.v2_mock.assert_called_once_with(self.root)
        for n in ('production_ready','live_signing_enabled','credential_enrollment_enabled','canonical_rollout_selection_changed','automatic_deployment_allowed'):self.assertIs(r[n],False)
    def test_terminal_budget_exact_boolean(self):
        for value in (0,1,None,'true'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,terminal_budget=value)
    def test_terminal_budget_exclusive(self):
        for mode in ('renewed_replay','deadline_replay','callback_replay','currentness_replay','hardened_replay','reply_replay','authority_v2'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,terminal_budget=True,**{mode:True})
    def test_terminal_budget_missing_runtime_no_fallback(self):
        self.terminal_budget_fixture();(self.root/module.TERMINAL_BUDGET_RUNTIME_PLAN).unlink()
        with self.assertRaises(module.PreflightError):self.terminal_budget_check()
    def test_terminal_budget_native_plan_cannot_self_approve(self):
        self.terminal_budget_fixture();self.edit(module.TERMINAL_BUDGET_PAIR_PLANS[0],selected_for_rollout=True)
        with self.assertRaises(module.PreflightError):self.terminal_budget_check()
    def test_terminal_budget_go_binding(self):
        self.terminal_budget_fixture();self.edit(module.TERMINAL_BUDGET_PAIR_PLANS[1],image_sha256='0'*64)
        with self.assertRaises(module.PreflightError):self.terminal_budget_check()
    def test_terminal_budget_receipt_cannot_select(self):
        self.terminal_budget_fixture();self.edit(self.terminal_budget_reports[0],canonical_rollout_selection_changed=True)
        with self.assertRaises(module.PreflightError):self.terminal_budget_check()
    def test_terminal_budget_default_isolation(self):
        self.terminal_budget_fixture();r=self.run_preflight();self.assertFalse(r['terminal_budget_build_inputs_checked']);self.v2_mock.assert_not_called()
    def test_terminal_budget_legacy_receipt_rejected(self):
        self.terminal_budget_fixture();d=json.loads((self.root/self.terminal_budget_reports[0]).read_text());d.pop('pair_integrity_consistent');d['candidate_pair_integrity_consistent']=True;self.write(self.terminal_budget_reports[0],d)
        with self.assertRaises(module.PreflightError):self.terminal_budget_check()
    def test_terminal_budget_exact_counts(self):
        self.terminal_budget_fixture();self.terminal_budget_result['native_file_records']=1157
        with self.assertRaisesRegex(module.PreflightError,'EXACT_V2_PAIR_COUNTS_REQUIRED'):self.terminal_budget_check()
    def test_terminal_budget_platform_integer_not_false(self):
        self.terminal_budget_fixture();plan=json.loads((self.root/module.TERMINAL_BUDGET_PAIR_PLANS[0]).read_text());plan['platform_acceptance']['ios']=0;self.write(module.TERMINAL_BUDGET_PAIR_PLANS[0],plan)
        with self.assertRaises(module.PreflightError):self.terminal_budget_check()
    def test_terminal_budget_go_self_approval(self):
        self.terminal_budget_fixture();self.edit(module.TERMINAL_BUDGET_PAIR_PLANS[1],all_five_platforms_accepted=True)
        with self.assertRaises(module.PreflightError):self.terminal_budget_check()
    def test_terminal_budget_result_cannot_claim_containment(self):
        self.terminal_budget_fixture();self.terminal_budget_result['contained_execution_accepted']=True
        with self.assertRaisesRegex(module.PreflightError,'V2_INTEGRITY_CANNOT_GRANT_APPROVAL'):self.terminal_budget_check()
    def tls_clock_fixture(self):
        # Mock only the separately tested V2 component boundary. This tests
        # orchestration of public metadata, never production acceptance.
        self.currentness_fixture();checkout=Path(__file__).resolve().parents[1]
        prior=json.loads((self.root/module.CURRENTNESS_HARDENING_PLAN).read_text())
        evidence=(self.root/prior['evidence']).read_bytes()
        fresh=json.loads((checkout/module.TLS_CLOCK_HARDENING_PLAN).read_text())
        self.put(fresh['evidence'],evidence);fresh['evidence_sha256']=self.hash(fresh['evidence'])
        self.write(module.TLS_CLOCK_HARDENING_PLAN,fresh)
        for source in module.TLS_CLOCK_CHECKER_SOURCES:self.put(source,(checkout/source).read_bytes())
        current_go=json.loads((self.root/module.CURRENTNESS_REPLAY_PLANS[1]).read_text())
        review=(self.root/current_go['software_evidence']).read_bytes()
        go=json.loads((checkout/module.TLS_CLOCK_PAIR_PLANS[1]).read_text())
        self.write(module.TLS_CLOCK_PAIR_PLANS[1],go);self.put(go['software_evidence'],review)
        self.put(module.TLS_CLOCK_PAIR_PLANS[0],(checkout/module.TLS_CLOCK_PAIR_PLANS[0]).read_bytes())
        self.tls_clock_result=dict(pair_integrity_consistent=True,input_sha256={self.source:self.hash(self.source)},
            native_file_records=1350,replay_archive_files=97,authority_dependency_archives=193,shared_dependency_archives=96,shared_source_inputs=25,
            canonical_rollout_selection_changed=False,production_installation_allowed=False,independent_service_deployment_accepted=False,contained_execution_accepted=False,
            all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        self.tls_clock_reports=[]
        for host in ('windows','linux'):
            name='artifacts/v2-pair-'+host+'.json';self.tls_clock_reports.append(name)
            self.write(name,dict(self.tls_clock_result,host=host,tests_passed=50,tests_skipped=0,
                checker_source_sha256={n:self.hash(n) for n in module.TLS_CLOCK_CHECKER_SOURCES}))
        runtime=json.loads((self.root/module.CURRENTNESS_RUNTIME_PLAN).read_text())
        runtime.update(native_candidate_plan=module.TLS_CLOCK_PAIR_PLANS[0],pair_evidence=self.tls_clock_reports)
        self.write(module.TLS_CLOCK_RUNTIME_PLAN,runtime)
        patch=mock.patch.object(module._tls_clock,'validate',return_value=self.tls_clock_result)
        self.v2_mock=patch.start();self.addCleanup(patch.stop)
    def tls_clock_check(self):return module.prepare(self.root,self.cloud,self.wallet,tls_clock=True)
    def test_tls_clock_missing_hardening_no_fallback(self):
        self.tls_clock_fixture();(self.root/module.TLS_CLOCK_HARDENING_PLAN).unlink()
        with self.assertRaises(module.PreflightError):self.tls_clock_check()
    def test_tls_clock_stale_hardening_denied(self):
        self.tls_clock_fixture()
        plan=json.loads((self.root/module.TLS_CLOCK_HARDENING_PLAN).read_text())
        data=json.loads((self.root/plan['evidence']).read_text())
        name=next(iter(data['source_sha256']));data['source_sha256'][name]='0'*64
        self.write(plan['evidence'],data)
        self.edit(module.TLS_CLOCK_HARDENING_PLAN,evidence_sha256=self.hash(plan['evidence']))
        with self.assertRaisesRegex(module.PreflightError,'REPLAY_HARDENING_SOURCE_CHANGED'):self.tls_clock_check()
    def test_tls_clock_read_only(self):
        self.tls_clock_fixture();r=self.tls_clock_check();self.assertTrue(r['tls_clock_build_inputs_checked']);self.v2_mock.assert_called_once_with(self.root)
        for n in ('production_ready','live_signing_enabled','credential_enrollment_enabled','canonical_rollout_selection_changed','automatic_deployment_allowed'):self.assertIs(r[n],False)
    def test_tls_clock_exact_boolean(self):
        for value in (0,1,None,'true'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,tls_clock=value)
    def test_tls_clock_exclusive(self):
        for mode in ('renewed_replay','deadline_replay','callback_replay','currentness_replay','hardened_replay','reply_replay','authority_v2','terminal_budget'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,tls_clock=True,**{mode:True})
    def test_tls_clock_missing_runtime_no_fallback(self):
        self.tls_clock_fixture();(self.root/module.TLS_CLOCK_RUNTIME_PLAN).unlink()
        with self.assertRaises(module.PreflightError):self.tls_clock_check()
    def test_tls_clock_native_plan_cannot_self_approve(self):
        self.tls_clock_fixture();self.edit(module.TLS_CLOCK_PAIR_PLANS[0],selected_for_rollout=True)
        with self.assertRaises(module.PreflightError):self.tls_clock_check()
    def test_tls_clock_go_binding(self):
        self.tls_clock_fixture();self.edit(module.TLS_CLOCK_PAIR_PLANS[1],image_sha256='0'*64)
        with self.assertRaises(module.PreflightError):self.tls_clock_check()
    def test_tls_clock_receipt_cannot_select(self):
        self.tls_clock_fixture();self.edit(self.tls_clock_reports[0],canonical_rollout_selection_changed=True)
        with self.assertRaises(module.PreflightError):self.tls_clock_check()
    def test_tls_clock_default_isolation(self):
        self.tls_clock_fixture();r=self.run_preflight();self.assertFalse(r['tls_clock_build_inputs_checked']);self.v2_mock.assert_not_called()
    def test_tls_clock_legacy_receipt_rejected(self):
        self.tls_clock_fixture();d=json.loads((self.root/self.tls_clock_reports[0]).read_text());d.pop('pair_integrity_consistent');d['candidate_pair_integrity_consistent']=True;self.write(self.tls_clock_reports[0],d)
        with self.assertRaises(module.PreflightError):self.tls_clock_check()
    def test_tls_clock_exact_counts(self):
        self.tls_clock_fixture();self.tls_clock_result['native_file_records']=1157
        with self.assertRaisesRegex(module.PreflightError,'EXACT_V2_PAIR_COUNTS_REQUIRED'):self.tls_clock_check()
    def test_tls_clock_platform_integer_not_false(self):
        self.tls_clock_fixture();plan=json.loads((self.root/module.TLS_CLOCK_PAIR_PLANS[0]).read_text());plan['platform_acceptance']['ios']=0;self.write(module.TLS_CLOCK_PAIR_PLANS[0],plan)
        with self.assertRaises(module.PreflightError):self.tls_clock_check()
    def test_tls_clock_go_self_approval(self):
        self.tls_clock_fixture();self.edit(module.TLS_CLOCK_PAIR_PLANS[1],all_five_platforms_accepted=True)
        with self.assertRaises(module.PreflightError):self.tls_clock_check()
    def test_tls_clock_result_cannot_claim_containment(self):
        self.tls_clock_fixture();self.tls_clock_result['contained_execution_accepted']=True
        with self.assertRaisesRegex(module.PreflightError,'V2_INTEGRITY_CANNOT_GRANT_APPROVAL'):self.tls_clock_check()
    def test_reply_exact_boolean(self):
        for value in (0,1,None,'true'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,reply_replay=value)
    def test_reply_exclusive(self):
        for mode in ('renewed_replay','deadline_replay','callback_replay','currentness_replay'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,reply_replay=True,**{mode:True})
    def test_reply_no_runtime_fallback(self):
        self.reply_fixture();(self.root/module.REPLY_RUNTIME_PLAN).unlink()
        with self.assertRaises(module.PreflightError):self.reply_check()
    def test_reply_wrong_pair(self):
        self.reply_fixture();self.edit(module.REPLY_RUNTIME_PLAN,native_candidate_plan=module.CURRENTNESS_REPLAY_PLANS[0])
        with self.assertRaises(module.PreflightError):self.reply_check()
    def test_reply_no_self_approval(self):
        self.reply_fixture();self.edit(module.REPLY_RUNTIME_PLAN,production_installation_allowed=True)
        with self.assertRaises(module.PreflightError):self.reply_check()
    def test_reply_receipt_no_selection(self):
        self.reply_fixture();self.edit(self.reply_reports[0],canonical_rollout_selection_changed=True)
        with self.assertRaises(module.PreflightError):self.reply_check()
    def test_reply_default_isolation(self):
        self.reply_fixture();result=self.run_preflight()
        self.assertFalse(result['reply_replay_build_inputs_checked'])
        self.assertNotIn(module.REPLY_RUNTIME_PLAN,result['input_sha256'])
    def test_currentness_mode_read_only_and_denied(self):
        self.currentness_fixture();old={p:self.hash(p) for p in (*module._replay.PLANS,module.PLANS['replay'],module.PLANS['handoff_layout'])}
        result=self.currentness_check();self.assertTrue(result['currentness_replay_build_inputs_checked'])
        for field in ('canonical_rollout_selection_changed','automatic_deployment_allowed','production_ready','credential_enrollment_enabled','live_signing_enabled','callback_replay_build_inputs_checked','deadline_replay_build_inputs_checked'):
            self.assertIs(result[field],False)
        for path,pin in old.items():self.assertEqual(self.hash(path),pin)
        self.assertIn('NATIVE_BROKER_AUTHENTICATED_CLOCK_AND_CURRENT_PORTS_REQUIRED',result['blockers'])
    def test_currentness_mode_exact_boolean(self):
        for value in (0,1,None,'true'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,currentness_replay=value)
    def test_currentness_mode_exclusive(self):
        for mode in ('renewed_replay','deadline_replay','callback_replay'):
            with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,currentness_replay=True,**{mode:True})
    def test_currentness_missing_runtime_has_no_fallback(self):
        self.currentness_fixture();(self.root/module.CURRENTNESS_RUNTIME_PLAN).unlink()
        with self.assertRaises(module.PreflightError):self.currentness_check()
    def test_currentness_missing_hardening_has_no_fallback(self):
        self.currentness_fixture();(self.root/module.CURRENTNESS_HARDENING_PLAN).unlink()
        with self.assertRaises(module.PreflightError):self.currentness_check()
    def test_currentness_wrong_pair_denied(self):
        self.currentness_fixture();self.edit(module.CURRENTNESS_RUNTIME_PLAN,native_candidate_plan=module.CALLBACK_REPLAY_PLANS[0])
        with self.assertRaises(module.PreflightError):self.currentness_check()
    def test_currentness_wrong_producer_denied(self):
        self.currentness_fixture();self.edit(self.currentness_reports[0],checker_source_sha256={n:self.hash(n) for n in [module.CALLBACK_PAIR_PRODUCER,*self.checker_sources[1:]]})
        with self.assertRaises(module.PreflightError):self.currentness_check()
    def test_currentness_self_approval_denied(self):
        self.currentness_fixture();self.edit(module.CURRENTNESS_RUNTIME_PLAN,production_installation_allowed=True)
        with self.assertRaises(module.PreflightError):self.currentness_check()
    def test_currentness_hardening_drift_denied(self):
        self.currentness_fixture();self.put(module.REPLAY_HARDENING_REQUIRED_SOURCES[0],b'changed public source')
        with self.assertRaisesRegex(module.PreflightError,'REPLAY_HARDENING_SOURCE_CHANGED'):self.currentness_check()
    def test_currentness_default_isolation(self):
        self.currentness_fixture();result=self.run_preflight()
        self.assertIs(result['currentness_replay_build_inputs_checked'],False)
        self.assertNotIn(module.CURRENTNESS_RUNTIME_PLAN,result['input_sha256'])
    def test_currentness_receipt_cannot_select_rollout(self):
        self.currentness_fixture();self.edit(self.currentness_reports[0],canonical_rollout_selection_changed=True)
        with self.assertRaises(module.PreflightError):self.currentness_check()
    def test_currentness_missing_host_report_denied(self):
        self.currentness_fixture();self.edit(module.CURRENTNESS_RUNTIME_PLAN,pair_evidence=self.currentness_reports[:1])
        with self.assertRaises(module.PreflightError):self.currentness_check()
    def host_review_fixture(self):
        checkout=Path(__file__).resolve().parents[1]
        sources=['tools/verify-host-review-startup-denial.py',
            'deployment/production-completion/render_host_containment.py',
            'deployment/production-completion/test_host_containment.py',module.PLANS['containment']]
        for name in sources:self.put(name,(checkout/name).read_bytes())
        source_pins={p:self.hash(p) for p in sources}
        actual_plan=json.loads((self.root/module.PLANS['containment']).read_text())
        actual,unit=module._host.review(self.root,actual_plan)
        self.assertIsNone(unit)
        self.host_reports=[]
        for host in ('windows','linux'):
            raw=b'\x7fELFsynthetic-unexecuted-containment-fixture'
            filename='artifacts/host/fixture-inputs-'+host+'/artifacts/fixture/host.bin'
            self.put(filename,raw)
            fixture_root=self.root/('artifacts/host/fixture-inputs-'+host)
            fixture_plan=dict(actual_plan,host_executable_artifact='artifacts/fixture/host.bin',
                host_executable_sha256=self.hash(filename),installed_executable='/usr/bin/false',
                working_directory='/var/empty',uid=65534,gid=65534,
                egress_addresses=['8.8.8.8'],devices=['/dev/tpmrm0'])
            fixture_result,unit=module._host.review(fixture_root,fixture_plan)
            unit_path='artifacts/host/fixture-'+host+'.service.review-only'
            self.put(unit_path,unit.encode('utf-8'))
            report_path='artifacts/host/operator-'+host+'.json';self.host_reports.append(report_path)
            self.write(report_path,dict(operator_host=host,source_sha256=source_pins,
                tests_passed=33,tests_skipped=0,public_fixture_plan=fixture_plan,
                fixture_unit_sha256=self.hash(unit_path),actual_pending_profile=actual,
                public_synthetic_fixture_only=True,review_startup_assertion_and_false_condition_rendered=True,
                systemd_syntax_verified_on_this_host=host=='linux',
                actual_assertion_evaluation_denied_on_this_host=host=='linux',
                generators_and_man_helpers_disabled=True,service_installed=False,service_started=False,
                fixture_executable_started=False,runtime_compatibility_accepted=False,
                kernel_sandbox_accepted=False,all_five_platforms_accepted=False,
                full_identifier_obfuscation=False,production_private_keys_accessed=False,
                production_ready=False,live_signing_enabled=False))
        self.write(module.PLANS['host_review'],dict(software_evidence=self.host_reports,
            software_evidence_sha256={p:self.hash(p) for p in self.host_reports},source_sha256=source_pins,
            actual_pending_plan_rendered=False,review_output_is_production_launcher=False,
            kernel_sandbox_accepted=False,browser_acceptance=False,full_identifier_obfuscation=False,
            production_ready=False,live_signing_enabled=False,independent_runtime_approval=None,
            platform_acceptance={p:False for p in ('windows','linux','android','ios','macos')},
            runtime_compatibility_blockers=actual['runtime_compatibility_blockers']))
    def rebind_host(self):
        self.edit(module.PLANS['host_review'],software_evidence_sha256={p:self.hash(p) for p in self.host_reports})
    def alter_host_unit(self,old,new):
        path='artifacts/host/fixture-linux.service.review-only'
        self.put(path,(self.root/path).read_bytes().replace(old,new))
        self.edit(self.host_reports[1],fixture_unit_sha256=self.hash(path));self.rebind_host()
    def hsm_fixture(self):
        self.hsm_observation='artifacts/hsm/observation.json'
        self.hsm_evidence='artifacts/hsm/verification.json'
        self.hsm_inspection='artifacts/hsm/inspection.json'
        self.hsm_manifest='artifacts/hsm/manifest.json'
        self.put('artifacts/hsm/public-hsm-evidence.zip',b'public attestation archive fixture')
        refs={};inspected=[]
        for i,role in enumerate(('release','checkpoint','root-receipt'),1):
            version='projects/'+module.PROJECT+'/locations/us-central1/keyRings/imortal-pilot-hsm/cryptoKeys/'+role+'/cryptoKeyVersions/1'
            fingerprint=format(i,'064x')
            refs[role]=dict(immutable_key_version_reference=version,public_spki_sha256=fingerprint,
                algorithm='EC_SIGN_P256_SHA256',observed_state='ENABLED',observed_protection_level='HSM',
                attested_generated_sensitive_never_extractable_attributes_verified=True,
                public_reference_matches_recorded_candidate=True,production_role_enrolled=False)
            inspected.append(dict(role=role,version=version,public_spki_sha256=fingerprint,
                algorithm='EC_SIGN_P256_SHA256',key_version_binding_verified=True,
                generated_sensitive_never_extractable_attributes_verified=True,
                public_key_binding_verified=True,metadata_consistency_checked=True,
                owner_chain_signature_and_certificate_time_verified=True,
                manufacturer_chain_independently_verified=True))
        self.write(self.hsm_evidence,dict(scope='fresh-public-hsm-evidence-not-enrollment',
            completed=True,manufacturer_and_owner_chains_verified=True,
            private_keys_read=False,keys_created=False,signing_performed=False,iam_changed=False,
            manufacturer_trust_approved=False,current_revocation_verified=False,
            production_ready=False,live_signing_enabled=False,
            archive_sha256=self.hash('artifacts/hsm/public-hsm-evidence.zip')))
        self.write(self.hsm_inspection,dict(keys=inspected,archive_sha256=self.hash('artifacts/hsm/public-hsm-evidence.zip')))
        self.write(self.hsm_manifest,{'public_fixture':True})
        self.write(self.hsm_observation,dict(scope='fresh-public-evidence-not-production-authority-enrollment',
            observed_public_bindings=refs,manufacturer_parser_compatibility_resolved=False,
            manufacturer_current_trust_and_revocation_accepted=False,
            independent_release_authority_accepted=False,private_key_material_read=False,
            signing_performed=False,keys_created=False,iam_changed=False,cloud_workloads_deployed=False,
            all_five_platforms_accepted=False,full_identifier_obfuscation=False,
            production_ready=False,live_signing_enabled=False,evidence=self.hsm_evidence,
            inspection=self.hsm_inspection,public_evidence_manifest=self.hsm_manifest))
        self.write(module.PLANS['hsm'],dict(observation=self.hsm_observation,public_references=refs,
            observation_is_authorization=False,manufacturer_current_trust_accepted=False,
            parser_compatibility_accepted=False,independent_identity_enrollment_accepted=False,
            browser_acceptance=False,credential_enrollment_enabled=False,full_identifier_obfuscation=False,
            production_ready=False,live_signing_enabled=False,approved_runtime_measurement=None,
            current_release_authority_endpoint=None,
            platform_acceptance={p:False for p in ('windows','linux','android','ios','macos')}))
        self.rebind_hsm()
    def rebind_hsm(self):
        plan=json.loads((self.root/module.PLANS['hsm']).read_text())
        observation=json.loads((self.root/self.hsm_observation).read_text())
        observation['observed_public_bindings']=plan['public_references']
        for field in ('evidence','inspection','public_evidence_manifest'):
            observation[field+'_sha256']=self.hash(observation[field])
        self.write(self.hsm_observation,observation)
        self.edit(module.PLANS['hsm'],observation_sha256=self.hash(self.hsm_observation))
    def replay_fixture(self):
        tests_path=Path(__file__).resolve().parents[1]/'tools/release-hardening/test_replay_pair_preflight.py'
        spec=importlib.util.spec_from_file_location('rollout_pair_fixtures',tests_path)
        fixtures=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixtures)
        fixture=fixtures.PairTests('test_consistent_pair_never_authorizes');fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        shutil.copytree(fixture.root,self.root,dirs_exist_ok=True)
        for original,target in zip(fixture.plans,module._replay.PLANS):
            self.put(target,(fixture.root/original).read_bytes())
        go_plan=json.loads((self.root/module._replay.PLANS[1]).read_text())
        self.go_report=go_plan['software_evidence']
        self.edit(self.go_report,extracted_fixed_fd4_fd5_preparation_runs=4)
        checkout=Path(__file__).resolve().parents[1]
        self.checker_sources=['tools/verify-replay-pair-preflight.py',
            'tools/release-hardening/replay_pair_preflight.py',
            'tools/release-hardening/test_replay_pair_preflight.py']
        for name in self.checker_sources:self.put(name,(checkout/name).read_bytes())
        pair=module._replay.validate(self.root)
        self.pair_reports=[]
        for host in ('windows','linux'):
            name='artifacts/pair-'+host+'.json';self.pair_reports.append(name)
            self.write(name,dict(pair,operator_host=host,tests_passed=26,tests_skipped=0,
                checker_source_sha256={n:self.hash(n) for n in self.checker_sources}))
        bootstrap_sources={}
        for name in ['tools/verify-replay-prepared-bootstrap.py']+[
            'components/staged-replay-store/'+n for n in ('directory_linux.go','ipc_linux.go','ipc_linux_test.go','fault_linux_test.go','go.mod','go.sum')]:
            self.put(name,b'public bootstrap fixture');bootstrap_sources[name]=self.hash(name)
        self.bootstrap_report='artifacts/prepared-bootstrap.json'
        self.write(self.bootstrap_report,dict(tests_and_subtests_per_run=171,
            pinned_preparation_cases=20,fixed_fd4_fd5_pinned_preparation_implemented=True,
            pins_rechecked_around_clock_and_after_sealing=True,
            preparation_preserves_borrowed_handles_and_no_ledger_writes=True,
            kernel_failure_cases=6,preparation_denial_cases=8,
            public_memfd_preparation_implemented=True,
            readonly_cloexec_exact_seals_and_single_alias_checked=True,
            prepared_loader_expiry_and_actor_separation_checked=True,
            canonical_encoder_cases=27,canonical_public_bootstrap_encoder_implemented=True,
            independent_python_canonical_vector_checked=True,zero_denial_output_checked=True,
            loader_uses_same_canonical_wire_contract=True,canonical_encoding_is_authorization=False,
            descriptor_issuance_implemented=False,privileged_namespace_setup_accepted=False,
            prepared_bootstrap_cases=19,race_runs=2,no_skips=True,go_vet_passed=True,
            fixed_fd3_fd4_fd5_composition_implemented=True,mandatory_independent_currentness_port=True,
            currentness_rechecked_before_storage_before_and_after_burn=True,
            revoked_or_rewound_postburn_denial_retains_record=True,
            descriptor_change_after_callback_denied=True,caller_descriptors_preserved=True,
            no_accepting_default_authority=True,production_entrypoint_installed=False,
            independent_authority_accepted=False,replicated_storage_accepted=False,
            all_five_platforms_accepted=False,full_identifier_obfuscation=False,
            production_private_keys_accessed=False,production_ready=False,live_signing_enabled=False,
            source_sha256=bootstrap_sources))
        self.write(module.PLANS['replay'],dict(native_candidate_plan=module._replay.PLANS[0],
            public_memfd_preparation_implemented=True,
            go_candidate_plan=module._replay.PLANS[1],production_entrypoint=None,
            production_installation_allowed=False,replicated_replay_storage_accepted=False,
            operator_mfa_and_control_accepted=False,native_factory_integration_accepted=False,
            all_five_platforms_accepted=False,full_identifier_obfuscation=False,
            production_ready=False,live_signing_enabled=False,
            independently_enrolled_channel_identity=None,independently_enrolled_approval_identity=None,
            approved_runtime_measurement=None,pair_evidence=self.pair_reports,
            prepared_bootstrap_evidence=self.bootstrap_report,
            prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report)))
    def denied(self):
        with self.assertRaises(module.PreflightError):self.run_preflight()
    def test_valid_candidates_remain_denied(self):
        result=self.run_preflight();self.assertFalse(result['automatic_deployment_allowed']);self.assertFalse(result['credential_enrollment_enabled']);self.assertFalse(result['live_signing_enabled']);self.assertGreater(len(result['blockers']),5);self.assertIn('INDEPENDENT_MEASURED_GUEST_RUNTIME_ACCEPTANCE_REQUIRED',result['blockers']);self.assertFalse(result['guest_inventory_is_current_attestation'])
    def test_pending_broker_path_adds_blockers_not_approval(self):
        result=self.run_preflight()
        self.assertTrue(result['pending_broker_path_enforced'])
        self.assertFalse(result['pending_broker_path_is_runtime_approval'])
        self.assertIn('NATIVE_BROKER_COORDINATOR_CONSUMER_HANDOFF_REQUIRED',result['blockers'])
        self.assertIn('CURRENT_REPLAY_HARDENING_REQUIRES_FRESH_COMPLETE_RUNTIME_ACCEPTANCE',result['blockers'])
    def test_renewed_inputs_are_read_only_diagnostics(self):
        self.renewed_fixture()
        old={p:self.hash(p) for p in (*module._replay.PLANS,module.PLANS['replay'],module.PLANS['handoff_layout'])}
        result=module.prepare(self.root,self.cloud,self.wallet,renewed_replay=True)
        self.assertTrue(result['renewed_replay_build_inputs_checked'])
        self.assertFalse(result['canonical_rollout_selection_changed'])
        self.assertFalse(result['production_ready']);self.assertFalse(result['automatic_deployment_allowed'])
        for p,h in old.items():self.assertEqual(self.hash(p),h)
    def test_renewed_mode_requires_exact_pair_paths(self):
        self.renewed_fixture();self.edit(module.RENEWED_RUNTIME_PLAN,native_candidate_plan=module._replay.PLANS[0])
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,renewed_replay=True)
    def test_renewed_mode_does_not_skip_handoff_source_check(self):
        self.renewed_fixture();layout=json.loads((self.root/module.RENEWED_HANDOFF_PLAN).read_text())
        layout['source_sha256'][module.HANDOFF_SOURCES[0]]='0'*64;self.write(module.RENEWED_HANDOFF_PLAN,layout)
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,renewed_replay=True)
    def test_renewed_mode_rejects_self_approval(self):
        self.renewed_fixture();self.edit(module.RENEWED_RUNTIME_PLAN,production_installation_allowed=True)
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,renewed_replay=True)
    def test_renewed_mode_requires_real_boolean(self):
        for value in (1,0,'true',None):
            with self.subTest(value=value),self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,renewed_replay=value)
    def test_renewed_mode_missing_record_has_no_legacy_fallback(self):
        self.renewed_fixture();(self.root/module.RENEWED_HANDOFF_PLAN).unlink()
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,renewed_replay=True)
    def test_deadline_mode_is_read_only_and_retains_production_blockers(self):
        self.deadline_fixture()
        old={p:self.hash(p) for p in (*module._replay.PLANS,module.PLANS['replay'],module.PLANS['handoff_layout'])}
        result=module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
        self.assertTrue(result['deadline_replay_build_inputs_checked'])
        self.assertFalse(result['renewed_replay_build_inputs_checked'])
        for field in ('canonical_rollout_selection_changed','production_ready','automatic_deployment_allowed','credential_enrollment_enabled','live_signing_enabled'):
            self.assertIs(result[field],False)
        self.assertIn('HSM_SERIAL_ZERO_SUPPORTED_COMPATIBILITY_POLICY_REQUIRED',result['blockers'])
        self.assertIn('NATIVE_BROKER_AUTHENTICATED_CLOCK_AND_CURRENT_PORTS_REQUIRED',result['blockers'])
        for path,pin in old.items():self.assertEqual(self.hash(path),pin)
    def test_deadline_mode_requires_real_boolean(self):
        for value in (1,0,None,'true'):
            with self.subTest(value=value),self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=value)
    def test_deadline_mode_cannot_combine_with_earlier_revision(self):
        with self.assertRaisesRegex(module.PreflightError,'ONE_READ_ONLY_REPLAY_REVISION_REQUIRED'):
            module.prepare(self.root,self.cloud,self.wallet,renewed_replay=True,deadline_replay=True)
    def test_deadline_mode_requires_exact_native_pair(self):
        self.deadline_fixture();self.edit(module.DEADLINE_RUNTIME_PLAN,native_candidate_plan=module.RENEWED_REPLAY_PLANS[0])
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_mode_does_not_skip_handoff_source_check(self):
        self.deadline_fixture();layout=json.loads((self.root/module.DEADLINE_HANDOFF_PLAN).read_text())
        layout['source_sha256'][module.HANDOFF_SOURCES[0]]='0'*64;self.write(module.DEADLINE_HANDOFF_PLAN,layout)
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_mode_rejects_self_approval(self):
        self.deadline_fixture();self.edit(module.DEADLINE_RUNTIME_PLAN,production_installation_allowed=True)
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_mode_missing_record_has_no_fallback(self):
        self.deadline_fixture();(self.root/module.DEADLINE_HANDOFF_PLAN).unlink()
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_mode_requires_exact_checker_producer(self):
        self.deadline_fixture();self.edit(self.deadline_pair_reports[0],checker_source_sha256={n:self.hash(n) for n in self.checker_sources})
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_mode_cannot_claim_selection_through_receipt(self):
        self.deadline_fixture();self.edit(self.deadline_pair_reports[0],canonical_rollout_selection_changed=True)
        with self.assertRaisesRegex(module.PreflightError,'DEADLINE_PAIR_RECEIPT_CANNOT_SELECT_ROLLOUT'):
            module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_mode_missing_receipt_selection_flag_denied(self):
        self.deadline_fixture();receipt=json.loads((self.root/self.deadline_pair_reports[0]).read_text())
        del receipt['canonical_rollout_selection_changed'];self.write(self.deadline_pair_reports[0],receipt)
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_mode_missing_operator_host_denied(self):
        self.deadline_fixture();self.edit(module.DEADLINE_RUNTIME_PLAN,pair_evidence=self.deadline_pair_reports[:1])
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_default_mode_does_not_select_deadline_records(self):
        self.deadline_fixture();result=self.run_preflight()
        self.assertIs(result['deadline_replay_build_inputs_checked'],False)
        self.assertNotIn(module.DEADLINE_RUNTIME_PLAN,result['input_sha256'])
    def test_deadline_mode_requires_current_hardening_report_path(self):
        self.deadline_fixture();old=json.loads((self.root/module.PLANS['replay_hardening']).read_text())
        self.edit(module.DEADLINE_HARDENING_PLAN,evidence=old['evidence'],evidence_sha256=old['evidence_sha256'])
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_hardening_report_cannot_hide_current_source_drift(self):
        self.deadline_fixture();self.put(module.REPLAY_HARDENING_REQUIRED_SOURCES[0],b'changed public source')
        with self.assertRaisesRegex(module.PreflightError,'REPLAY_HARDENING_SOURCE_CHANGED'):
            module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_deadline_hardening_missing_record_has_no_fallback(self):
        self.deadline_fixture();(self.root/module.DEADLINE_HARDENING_PLAN).unlink()
        with self.assertRaises(module.PreflightError):module.prepare(self.root,self.cloud,self.wallet,deadline_replay=True)
    def test_broker_topology_cannot_self_approve(self):
        self.edit(module.PLANS['broker_topology'],topology_accepted=True);self.denied()
    def test_broker_topology_document_binding(self):
        plan=json.loads((self.root/module.PLANS['broker_topology']).read_text())
        self.put(plan['design_document'],b'changed public document');self.denied()
    def test_current_hardening_source_binding(self):
        self.put(module.REPLAY_HARDENING_REQUIRED_SOURCES[0],b'changed public source');self.denied()
    def mutate_hardening_report(self,change):
        plan=json.loads((self.root/module.PLANS['replay_hardening']).read_text())
        report=json.loads((self.root/plan['evidence']).read_text());change(report)
        self.write(plan['evidence'],report)
        self.edit(module.PLANS['replay_hardening'],evidence_sha256=self.hash(plan['evidence']))
    def test_rebound_hardening_report_is_not_approval(self):
        self.mutate_hardening_report(lambda r:r.update(production_ready=True));self.denied()
    def test_hardening_critical_source_omission(self):
        self.mutate_hardening_report(lambda r:r['source_sha256'].pop(module.REPLAY_HARDENING_REQUIRED_SOURCES[0]));self.denied()
    def test_hardening_secret_path_rejected_before_open(self):
        self.mutate_hardening_report(lambda r:r['source_sha256'].update({'components/staged-replay-store/.env.go':'a'*64}))
        with mock.patch.object(module.os,'open',wraps=module.os.open) as opened:
            self.denied();self.assertFalse(any('.env.go' in str(call.args[0]) for call in opened.call_args_list))
    def test_image_tampering(self):self.put('artifacts/image.squashfs',b'changed');self.denied()
    def test_source_tampering(self):self.put(self.source,b'changed');self.denied()
    def test_archive_tampering(self):self.put('artifacts/factory/provider-factory.a',b'changed');self.denied()
    def test_review_tampering(self):self.put('artifacts/review.txt',b'changed');self.denied()
    def test_observation_cannot_approve(self):self.edit(self.cloud,production_ready=True);self.denied()
    def test_incomplete_query(self):self.edit(self.cloud,observations={});self.denied()
    def test_project_mismatch(self):self.edit(self.wallet,project='other');self.denied()
    def test_budget_mismatch(self):
        self.edit(module.PROJECT_BUDGET, initial_total_monthly_ceiling_usd=301)
        with self.assertRaisesRegex(module.PreflightError, 'CURRENT_PROJECT_BUDGET_BINDING_REQUIRED'):
            self.run_preflight()
        self.edit(module.PLANS['budget'], superseded_by_sha256=self.hash(module.PROJECT_BUDGET))
        with self.assertRaisesRegex(module.PreflightError, 'CURRENT_PROJECT_BUDGET_BINDING_REQUIRED'):
            self.run_preflight()
    def test_path_traversal(self):self.edit(module.PLANS['runtime'],image='artifacts/../../private.squashfs');self.denied()
    def test_environment_path_forbidden(self):self.edit(module.PLANS['runtime'],image='components/.env');self.denied()
    def test_duplicate_json(self):self.put(self.cloud,b'{"project":"a","project":"b"}');self.denied()
    def test_host_containment_is_always_pending(self):
        result=self.run_preflight();self.assertFalse(result['host_containment_accepted'])
        self.assertIn('HOST_CGROUP_CONTAINMENT_AND_WHOLE_GROUP_RETIREMENT_NOT_ACCEPTED',result['blockers'])
        self.assertIn(module.PLANS['containment'],result['input_sha256'])
    def test_forged_kernel_containment_acceptance(self):
        self.edit(module.PLANS['containment'],kernel_cgroup_enforcement_accepted=True);self.denied()
    def test_missing_containment_evidence(self):
        self.write(module.PLANS['containment'],{'protocol':'imortal-host-containment-pending-v1'});self.denied()
    def control_audit(self):
        self.write('artifacts/public-iam.json',{'public_metadata':True})
        self.write('artifacts/control-audit.json',dict(scope='public-cloud-control-plane-audit-not-effective-access-or-enrollment',project=module.PROJECT,input_sha256={'artifacts/public-iam.json':self.hash('artifacts/public-iam.json')},cloud_resources_modified=False,credentials_exported=False,production_ready=False,live_signing_enabled=False,independent_control_accepted=False))
        self.edit(module.PLANS['control'],audit_report='artifacts/control-audit.json',audit_report_sha256=self.hash('artifacts/control-audit.json'))
    def test_control_cannot_self_approve(self):self.edit(module.PLANS['control'],independent_control_accepted=True);self.denied()
    def test_control_cannot_self_attest_isolation_or_mfa(self):
        for field in ('observation_is_approval','operator_mfa_acceptance_established','guest_credential_absence_verified'):
            with self.subTest(field=field):
                self.edit(module.PLANS['control'],**{field:True});self.denied();self.edit(module.PLANS['control'],**{field:False})
    def test_missing_control_plan(self):(self.root/module.PLANS['control']).unlink();self.denied()
    def test_public_control_audit_remains_pending(self):
        self.control_audit();result=self.run_preflight()
        self.assertIn('INDEPENDENT_OPERATOR_CONTROL_ACCEPTANCE_REQUIRED',result['blockers']);self.assertFalse(result['automatic_deployment_allowed'])
    def test_control_dependency_tampering(self):self.control_audit();self.write('artifacts/public-iam.json',{'changed':True});self.denied()
    def test_control_audit_project_mismatch(self):
        self.control_audit();self.edit('artifacts/control-audit.json',project='other');self.edit(module.PLANS['control'],audit_report_sha256=self.hash('artifacts/control-audit.json'));self.denied()
    def test_control_audit_cannot_enable_production(self):
        self.control_audit();self.edit('artifacts/control-audit.json',production_ready=True);self.edit(module.PLANS['control'],audit_report_sha256=self.hash('artifacts/control-audit.json'));self.denied()
    def test_current_replay_inputs_required(self):
        result=self.run_preflight()
        self.assertTrue(result['replay_candidate_pair_integrity_reverified'])
        self.assertTrue(result['replay_prepared_bootstrap_source_evidence_reverified'])
        self.assertFalse(result['runtime_and_policy_independently_approved'])
        self.assertIn('BOOTSTRAP_CURRENTNESS_SERVICE_AND_RUNTIME_POLICY_ENROLLMENT_REQUIRED',result['blockers'])
    def test_missing_replay_plan(self):(self.root/module.PLANS['replay']).unlink();self.denied()
    def test_replay_plan_redirect(self):self.edit(module.PLANS['replay'],native_candidate_plan='deployment/other.json');self.denied()
    def test_replay_image_tampering(self):self.put('artifacts/go/image.squashfs',b'changed');self.denied()
    def test_replay_source_tampering(self):self.put('components/public.c',b'changed');self.denied()
    def test_replay_claimed_approval_denied(self):self.edit(module.PLANS['replay'],approved_runtime_measurement='a'*64);self.denied()
    def test_missing_cross_host_receipt(self):self.edit(module.PLANS['replay'],pair_evidence=self.pair_reports[:1]);self.denied()
    def test_duplicate_cross_host_identity(self):self.edit(self.pair_reports[1],operator_host='windows');self.denied()
    def test_stale_cross_host_snapshot(self):self.edit(self.pair_reports[0],input_sha256={});self.denied()
    def test_changed_pair_checker(self):self.put(self.checker_sources[0],b'changed checker');self.denied()
    def test_bootstrap_report_tamper(self):self.edit(self.bootstrap_report,no_accepting_default_authority=False);self.denied()
    def test_bootstrap_source_tamper(self):self.put('components/staged-replay-store/ipc_linux.go',b'changed');self.denied()
    def test_missing_bootstrap_report_hash(self):self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=None);self.denied()
    def test_bootstrap_success_metadata_is_not_approval(self):
        self.edit(self.bootstrap_report,independent_authority_accepted=True)
        self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()
    def test_boolean_bootstrap_count_rejected(self):
        self.edit(self.bootstrap_report,tests_and_subtests_per_run=True)
        self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()
    def test_nonfinite_json_rejected(self):self.put(self.cloud,b'{"extra":NaN}');self.denied()
    def test_credential_path_denied_before_open(self):
        with mock.patch.object(module.os,'open',wraps=module.os.open) as opened:
            self.edit(module.PLANS['runtime'],image='artifacts/.env.production.squashfs');self.denied()
            self.assertFalse(any('.env' in str(call.args[0]) for call in opened.call_args_list))
    def test_substituted_descriptor_denied_before_read(self):
        alternate=self.root/'artifacts/alternate';alternate.write_bytes(b'public substitution sentinel')
        original=module.os.open
        def substituted(path,flags,*args,**kwargs):
            return original(alternate if Path(path)==self.root/module.PLANS['trust'] else path,flags,*args,**kwargs)
        with mock.patch.object(module.os,'open',side_effect=substituted),mock.patch.object(module.os,'fdopen',wraps=module.os.fdopen) as reader:
            self.denied();reader.assert_not_called()
    def test_replay_installation_flag_cannot_self_approve(self):
        self.edit(module.PLANS['replay'],production_installation_allowed=True);self.denied()
    def test_rebound_missing_currentness_guard_denied(self):
        self.edit(self.bootstrap_report,mandatory_independent_currentness_port=False)
        self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()
    def test_unknown_checker_secret_path_denied(self):
        self.edit(self.pair_reports[0],checker_source_sha256={'components/.env.production':'a'*64});self.denied()
    def test_rebound_validator_substitution_denied(self):
        self.put(self.checker_sources[1],b'public substituted validator')
        for report in self.pair_reports:
            self.edit(report,checker_source_sha256={n:self.hash(n) for n in self.checker_sources})
        self.denied()
    def test_bootstrap_environment_source_denied_before_open(self):
        report=json.loads((self.root/self.bootstrap_report).read_text())
        report['source_sha256']['components/staged-replay-store/.env.go']='a'*64
        self.write(self.bootstrap_report,report)
        self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report))
        with mock.patch.object(module.os,'open',wraps=module.os.open) as opened:
            self.denied();self.assertFalse(any('.env' in str(call.args[0]) for call in opened.call_args_list))
    def test_missing_hsm_public_candidate(self):(self.root/module.PLANS['hsm']).unlink();self.denied()
    def test_hsm_trust_cannot_self_approve(self):self.edit(module.PLANS['hsm'],manufacturer_current_trust_accepted=True);self.denied()
    def test_hsm_platform_cannot_be_omitted(self):self.edit(module.PLANS['hsm'],platform_acceptance={'linux':False});self.denied()
    def test_hsm_observation_tampering(self):self.edit(self.hsm_observation,private_key_material_read=True);self.denied()
    def test_missing_hsm_observation_hash(self):self.edit(module.PLANS['hsm'],observation_sha256=None);self.denied()
    def test_hsm_archive_tampering(self):self.put('artifacts/hsm/public-hsm-evidence.zip',b'changed');self.denied()
    def test_hsm_role_fingerprint_alias(self):
        plan=json.loads((self.root/module.PLANS['hsm']).read_text())
        plan['public_references']['checkpoint']['public_spki_sha256']=plan['public_references']['release']['public_spki_sha256']
        self.write(module.PLANS['hsm'],plan);self.rebind_hsm();self.denied()
    def test_hsm_role_key_reference_alias(self):
        plan=json.loads((self.root/module.PLANS['hsm']).read_text())
        plan['public_references']['checkpoint']['immutable_key_version_reference']=plan['public_references']['release']['immutable_key_version_reference']
        self.write(module.PLANS['hsm'],plan);self.rebind_hsm();self.denied()
    def test_rebound_hsm_inspection_reference_mismatch(self):
        report=json.loads((self.root/self.hsm_inspection).read_text());report['keys'][0]['public_spki_sha256']='f'*64
        self.write(self.hsm_inspection,report);self.rebind_hsm();self.denied()
    def test_hsm_crypto_checks_cannot_claim_current_trust(self):
        self.edit(self.hsm_evidence,current_revocation_verified=True);self.rebind_hsm();self.denied()
    def test_rebound_hsm_retrieval_cannot_claim_live_hardware(self):
        self.edit(self.hsm_evidence,retrieval_proves_current_hsm_state=True);self.rebind_hsm()
        with self.assertRaisesRegex(module.PreflightError,'HSM_RETRIEVAL_IS_NOT_CURRENT_STATE_ATTESTATION'):self.run_preflight()
    def test_explicit_hsm_creation_semantics_grant_no_approval(self):
        self.edit(self.hsm_evidence,attestation_statement_origin='key_creation_operation',retrieval_proves_current_hsm_state=False,
            retrieval_timestamp_is_attestation_timestamp=False,challenge_bound_hsm_statement_obtained=False,
            manufacturer_bulletin_enrollment_accepted=False);self.rebind_hsm()
        result=self.run_preflight();self.assertFalse(result['production_ready']);self.assertFalse(result['hsm_current_trust_or_parser_compatibility_accepted'])
    def test_hsm_private_reference_field_denied_without_echo(self):
        plan=json.loads((self.root/module.PLANS['hsm']).read_text())
        plan['public_references']['release']['private_key']='PUBLIC-REJECTION-SENTINEL'
        self.write(module.PLANS['hsm'],plan);self.rebind_hsm()
        with self.assertRaises(module.PreflightError) as error:self.run_preflight()
        self.assertNotIn('PUBLIC-REJECTION-SENTINEL',str(error.exception))
    def test_missing_host_review_plan(self):(self.root/module.PLANS['host_review']).unlink();self.denied()
    def test_host_review_cannot_claim_kernel_acceptance(self):self.edit(module.PLANS['host_review'],kernel_sandbox_accepted=True);self.denied()
    def test_host_review_requires_all_platform_rows(self):self.edit(module.PLANS['host_review'],platform_acceptance={'linux':False});self.denied()
    def test_host_review_source_change(self):self.put('deployment/production-completion/render_host_containment.py',b'changed');self.denied()
    def test_host_compatibility_gaps_cannot_be_removed(self):self.edit(module.PLANS['host_review'],runtime_compatibility_blockers=[]);self.denied()
    def test_missing_host_operator_receipt(self):self.edit(module.PLANS['host_review'],software_evidence=self.host_reports[:1]);self.denied()
    def test_duplicate_host_operator_identity(self):self.edit(self.host_reports[1],operator_host='windows');self.rebind_host();self.denied()
    def test_rebound_extra_host_unit_command_denied(self):
        self.alter_host_unit(b'ExecStart=/usr/bin/false',b'ExecStart=/usr/bin/false\nExecStartPre=/bin/sh');self.denied()
    def test_rebound_removed_host_startup_assertion_denied(self):
        self.alter_host_unit(b'AssertPathExists=!/\n',b'');self.denied()
    def test_host_fixture_cannot_self_approve(self):
        report=json.loads((self.root/self.host_reports[0]).read_text());report['public_fixture_plan']['enabled']=True
        self.write(self.host_reports[0],report);self.rebind_host();self.denied()
    def test_host_fixture_input_changed(self):self.put('artifacts/host/fixture-inputs-linux/artifacts/fixture/host.bin',b'changed');self.denied()
    def test_host_receipt_cannot_claim_service_started(self):self.edit(self.host_reports[0],service_started=True);self.rebind_host();self.denied()
    def test_windows_host_receipt_cannot_claim_linux_execution(self):
        self.edit(self.host_reports[0],systemd_syntax_verified_on_this_host=True);self.rebind_host();self.denied()
    def test_host_actual_profile_boolean_type_cannot_be_rebound(self):
        report=json.loads((self.root/self.host_reports[0]).read_text())
        report['actual_pending_profile']['kernel_enforcement_verified']=0
        self.write(self.host_reports[0],report);self.rebind_host();self.denied()
    def test_rebound_host_unit_crlf_normalization_denied(self):
        self.alter_host_unit(b'\n',b'\r\n');self.denied()
    def test_bootstrap_canonical_encoder_evidence_required(self):
        self.edit(self.bootstrap_report,canonical_public_bootstrap_encoder_implemented=False)
        self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()
    def test_bootstrap_encoding_cannot_authorize(self):
        self.edit(self.bootstrap_report,canonical_encoding_is_authorization=True)
        self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()

    def test_sealed_bootstrap_checks_cannot_be_removed_and_rebound(self):
        original=json.loads((self.root/self.bootstrap_report).read_text())
        for field in ('public_memfd_preparation_implemented',
                'readonly_cloexec_exact_seals_and_single_alias_checked',
                'prepared_loader_expiry_and_actor_separation_checked'):
            with self.subTest(field=field):
                changed=dict(original);changed.pop(field);self.write(self.bootstrap_report,changed)
                self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()

    def test_sealed_bootstrap_counts_require_exact_integer_evidence(self):
        original=json.loads((self.root/self.bootstrap_report).read_text())
        for field,values in {'kernel_failure_cases':(None,True,6.0,5,7),
                'preparation_denial_cases':(None,True,8.0,7,9),
                'tests_and_subtests_per_run':(None,True,171.0,170)}.items():
            for value in values:
                with self.subTest(field=field,value=value):
                    changed=dict(original);changed[field]=value;self.write(self.bootstrap_report,changed)
                    self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()

    def test_encoder_only_evidence_downgrade_denied_after_hash_rebinding(self):
        report=json.loads((self.root/self.bootstrap_report).read_text())
        report['tests_and_subtests_per_run']=129
        for field in ('kernel_failure_cases','preparation_denial_cases',
                'public_memfd_preparation_implemented',
                'readonly_cloexec_exact_seals_and_single_alias_checked',
                'prepared_loader_expiry_and_actor_separation_checked'):report.pop(field)
        self.write(self.bootstrap_report,report)
        self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()

    def test_kernel_fault_source_binding_cannot_be_omitted(self):
        report=json.loads((self.root/self.bootstrap_report).read_text())
        report['source_sha256'].pop('components/staged-replay-store/fault_linux_test.go')
        self.write(self.bootstrap_report,report)
        self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report));self.denied()

    def test_rollout_plan_must_require_public_sealed_preparation(self):
        self.edit(module.PLANS['replay'],public_memfd_preparation_implemented=False);self.denied()

    def test_live_pinned_preparation_claims_cannot_be_rebound_away(self):
        original=json.loads((self.root/self.bootstrap_report).read_text())
        changes={field:False for field in ('fixed_fd4_fd5_pinned_preparation_implemented',
            'pins_rechecked_around_clock_and_after_sealing',
            'preparation_preserves_borrowed_handles_and_no_ledger_writes')}
        for field,value in [*changes.items(),*[("pinned_preparation_cases",v) for v in (None,True,20.0,19,21)]]:
            with self.subTest(field=field,value=value):
                changed=dict(original);changed[field]=value;self.write(self.bootstrap_report,changed)
                self.edit(module.PLANS['replay'],prepared_bootstrap_evidence_sha256=self.hash(self.bootstrap_report))
                with self.assertRaisesRegex(module.PreflightError,'PREPARED_BOOTSTRAP_SOFTWARE_EVIDENCE_REQUIRED'):self.run_preflight()

    def test_extracted_pinned_preparation_cases_required_with_fresh_pair(self):
        for value in (None,True,4.0,3,5):
            with self.subTest(value=value):
                self.edit(self.go_report,extracted_fixed_fd4_fd5_preparation_runs=value)
                pair=module._replay.validate(self.root)
                for report in self.pair_reports:self.edit(report,input_sha256=pair['input_sha256'])
                with self.assertRaisesRegex(module.PreflightError,'EXTRACTED_PINNED_PREPARATION_EVIDENCE_REQUIRED'):self.run_preflight()

    def test_missing_process_handoff_layout_denied(self):
        (self.root/module.PLANS['handoff_layout']).unlink();self.denied()

    def test_process_fd_meanings_cannot_be_mixed(self):
        original=json.loads((self.root/module.PLANS['handoff_layout']).read_text())
        for role,fd,value in (('receiver_node_loader','3','sealed_public_replay_bootstrap'),
                ('replay_service','4','sealed_node_bootstrap'),
                ('replay_service','5','credential_seqpacket_socket'),
                ('receiver_node_loader','12','credential_seqpacket_socket')):
            with self.subTest(role=role,fd=fd):
                changed=json.loads(json.dumps(original));changed['layouts'][role][fd]=value
                self.write(module.PLANS['handoff_layout'],changed)
                with self.assertRaisesRegex(module.PreflightError,'PENDING_PROCESS_SPECIFIC_HANDOFF_LAYOUT_REQUIRED'):self.run_preflight()

    def test_process_layout_cannot_claim_fd12_admission(self):
        self.edit(module.PLANS['handoff_layout'],receiver_factories_admit_fd12=True);self.denied()

    def test_layout_cannot_become_a_launcher_or_approval(self):
        original=json.loads((self.root/module.PLANS['handoff_layout']).read_text())
        for field,value in (('enabled',True),('descriptor_transfer_implemented',True),
                ('descriptor_issuance_implemented',True),('namespace_setup_accepted',True),
                ('production_entrypoint','/bin/sh'),('command',['bash']),('enabled',0)):
            with self.subTest(field=field,value=value):
                changed=dict(original);changed[field]=value;self.write(module.PLANS['handoff_layout'],changed);self.denied()

    def test_layout_requires_current_source_bindings(self):
        self.put('components/tee-secret-runtime/receiver_exec.c',b'changed layout source')
        with self.assertRaisesRegex(module.PreflightError,'HANDOFF_LAYOUT_SOURCE_CHANGED'):self.run_preflight()

    def test_layout_cannot_select_private_source_paths(self):
        layout=json.loads((self.root/module.PLANS['handoff_layout']).read_text())
        layout['source_sha256']['components/.env.handoff']='a'*64;self.write(module.PLANS['handoff_layout'],layout)
        with self.assertRaisesRegex(module.PreflightError,'HANDOFF_FIXED_SOURCE_BINDINGS_REQUIRED'):self.run_preflight()

    def test_layout_all_platforms_must_remain_pending(self):
        original=json.loads((self.root/module.PLANS['handoff_layout']).read_text())
        for platform in ('windows','linux','android','ios','macos'):
            for value in (True,0,None):
                with self.subTest(platform=platform,value=value):
                    changed=json.loads(json.dumps(original));changed['platform_acceptance'][platform]=value
                    self.write(module.PLANS['handoff_layout'],changed)
                    with self.assertRaisesRegex(module.PreflightError,'HANDOFF_ALL_FIVE_PLATFORM_ACCEPTANCE_PENDING_REQUIRED'):self.run_preflight()

    def test_rollout_requires_v2_pending_provider_plan(self):
        self.edit(module.PLANS['native_provider_host'],required_production_host_entrypoint='imortal_provider_host_once_v1')
        with self.assertRaisesRegex(module.PreflightError,'PROVIDER_V2_PENDING_PLAN_REQUIRED'):self.run_preflight()
    def test_rollout_provider_authority_cannot_self_promote(self):
        self.edit(module.PLANS['native_provider_host'],production_factory_authority_implemented=True)
        with self.assertRaisesRegex(module.PreflightError,'PROVIDER_V2_PENDING_PLAN_REQUIRED'):self.run_preflight()
    def test_rollout_provider_validator_is_source_bound(self):
        self.put(module.PROVIDER_POLICY_SOURCES[0],b'changed checker')
        with self.assertRaisesRegex(module.PreflightError,'PROVIDER_PLAN_VALIDATOR_SOURCE_CHANGED'):self.run_preflight()
    def test_rollout_catalog_validator_is_source_bound(self):
        self.put(module.PROVIDER_POLICY_SOURCES[2],b'changed public catalog checker')
        with self.assertRaisesRegex(module.PreflightError,'PROVIDER_PLAN_VALIDATOR_SOURCE_CHANGED'):self.run_preflight()
    def test_rollout_requires_transitive_source_manifest(self):
        (self.root/module._provider.store_catalog.MANIFEST).unlink()
        with self.assertRaisesRegex(module.PreflightError,'NATIVE_STORE_SOURCE_CATALOG_REQUIRED'):self.run_preflight()
    def test_rollout_transitive_source_change_denies(self):
        self.put('components/native-session-storage/I_MortalPublicFixture.cs',b'changed public fixture')
        with self.assertRaisesRegex(module.PreflightError,'NATIVE_STORE_SOURCE_CATALOG_REQUIRED'):self.run_preflight()
    def test_rollout_unlisted_transitive_source_denies(self):
        self.put('components/native-session-storage/Unlisted.cs',b'public fixture')
        with self.assertRaisesRegex(module.PreflightError,'NATIVE_STORE_SOURCE_CATALOG_REQUIRED'):self.run_preflight()
    def test_rollout_catalog_platform_drift_denies(self):
        name=module._provider.store_catalog.MANIFEST;doc=json.loads((self.root/name).read_text())
        doc['platforms']['ios'].pop(next(iter(doc['platforms']['ios'])))
        self.write(name,doc)
        with self.assertRaisesRegex(module.PreflightError,'NATIVE_STORE_SOURCE_CATALOG_REQUIRED'):self.run_preflight()
    def test_rollout_catalog_late_recheck_denies_changed_result(self):
        original=module._provider.store_catalog.check;calls=[]
        def check(root):
            result=original(root);calls.append(1)
            if len(calls)==2:result[module._provider.store_catalog.MANIFEST]='0'*64
            return result
        with mock.patch.object(module._provider.store_catalog,'check',side_effect=check):
            with self.assertRaisesRegex(module.PreflightError,'NATIVE_STORE_SOURCE_CATALOG_CHANGED'):self.run_preflight()
    def test_rollout_catalog_source_inputs_recorded_without_admission(self):
        result=self.run_preflight()
        self.assertIn(module._provider.store_catalog.MANIFEST,result['input_sha256'])
        self.assertIn('components/native-session-storage/I_MortalPublicFixture.cs',result['input_sha256'])
        self.assertFalse(result['production_ready']);self.assertFalse(result['automatic_deployment_allowed'])
    def test_rollout_other_build_paths_remain_rejected(self):
        path='build/I_Mortal-unlisted.props';self.put(path,b'public fixture')
        original=module._provider.store_catalog.check
        def check(root):
            result=original(root);result[path]=hashlib.sha256(b'public fixture').hexdigest();return result
        with mock.patch.object(module._provider.store_catalog,'check',side_effect=check):
            with self.assertRaisesRegex(module.PreflightError,'INVALID_ARTIFACT_PATH'):self.run_preflight()
    def test_rollout_provider_pending_blockers_cover_all_platforms(self):
        result=self.run_preflight();self.assertTrue(result['provider_v2_pending_plan_enforced']);self.assertFalse(result['automatic_deployment_allowed'])
        for platform in ['windows','linux','android','ios','macos']:self.assertIn('provider-native-host:'+platform+':hardware_key_provider',result['blockers'])

    def test_pending_activation_flags_are_exact_false(self):
        for field in ('billable_authority_runtime_provisioning_enabled','services_deployed','live_signing_enabled','trading_model_modifications_permitted'):
            for value in (True,0,None):
                with self.subTest(field=field,value=value):
                    original=json.loads((self.root/module.PLANS['budget']).read_text())
                    self.edit(module.PLANS['budget'],**{field:value})
                    with self.assertRaisesRegex(module.PreflightError,'PENDING_BUDGET_CANNOT_AUTHORIZE_RUNTIME'):self.run_preflight()
                    self.write(module.PLANS['budget'],original)
    def test_release_cannot_self_promote(self):
        original=json.loads((self.root/module.PLANS['budget']).read_text())
        for field,value in [('automatic_promotion_from_test_success_allowed',True),('independent_release_signature_required',False),('approved_release_artifacts',['candidate']),('production_entrypoint','fixture')]:
            with self.subTest(field=field):
                changed=json.loads(json.dumps(original));changed['release_policy'][field]=value;self.write(module.PLANS['budget'],changed)
                with self.assertRaisesRegex(module.PreflightError,'PENDING_RELEASE_CANNOT_SELF_PROMOTE'):self.run_preflight()
        self.write(module.PLANS['budget'],original)

class PendingServicePolicyTests(unittest.TestCase):
    def plan(self):return json.loads((module.ROOT/module.PLANS['services']).read_text())
    def test_current_pending_services_valid(self):module.validate_pending_services(self.plan())
    def test_no_unverified_deployment_or_identity_claim(self):
        for field in ('public_deployment_inventory','approved_bootstrap_identity','independent_release_authority','approved_channel_identity'):
            for value in ({'url':'https://unverified.invalid'},'',False):
                with self.subTest(field=field,value=value):
                    plan=self.plan();plan[field]=value
                    with self.assertRaises(module.PreflightError):module.validate_pending_services(plan)
    def test_missing_explicit_null_is_denied(self):
        plan=self.plan();del plan['public_deployment_inventory']
        with self.assertRaises(module.PreflightError):module.validate_pending_services(plan)
    def test_false_flags_reject_truthy_and_integer_values(self):
        for field in ('production_factory_installed','all_services_on_one_vm_qualifies_as_independent','local_callback_or_fixture_qualifies_as_independent','automatic_key_creation_or_self_enrollment_allowed','production_ready','live_signing_enabled','existing_public_key_candidates_are_enrolled_services','operator_control_accepted'):
            for value in (True,0,None):
                with self.subTest(field=field,value=value):
                    plan=self.plan();plan[field]=value
                    with self.assertRaises(module.PreflightError):module.validate_pending_services(plan)
    def test_all_seven_nonduplicated_roles_required(self):
        for roles in ([],list(module.INDEPENDENT_SERVICE_ROLES[:-1]),[module.INDEPENDENT_SERVICE_ROLES[0]]*7,list(module.INDEPENDENT_SERVICE_ROLES)+['extra'],[{}]*7):
            with self.subTest(roles=roles):
                plan=self.plan();plan['required_services']=roles
                with self.assertRaises(module.PreflightError):module.validate_pending_services(plan)

class PendingTrustPolicyTests(unittest.TestCase):
    def plan(self):return json.loads((module.ROOT/module.PLANS['trust']).read_text())
    def test_current_pending_trust_valid(self):module.validate_pending_trust(self.plan())
    def test_configured_pin_is_not_enrollment(self):
        for value in ('a'*64,'',False,{}):
            with self.subTest(value=value):
                plan=self.plan();plan['channel']['protectedTlsSpkiDigest']=value
                with self.assertRaises(module.PreflightError):module.validate_pending_trust(plan)
    def test_missing_pin_is_not_explicit_pending_state(self):
        plan=self.plan();del plan['channel']['protectedTlsSpkiDigest']
        with self.assertRaises(module.PreflightError):module.validate_pending_trust(plan)
    def test_unapproved_workload_and_dependencies_denied(self):
        for group,field in [('workload','signedReleaseManifest'),('securityPolicy','independentApprovalSignature'),('dependencies','protectedSigner')]:
            with self.subTest(group=group):
                plan=self.plan();plan[group][field]='unverified'
                with self.assertRaises(module.PreflightError):module.validate_pending_trust(plan)
    def test_diagnostic_replay_and_weakened_challenge_denied(self):
        for field,value in [('freshVerifierIssuedChallengeRequired',False),('singleUseChallengeRequired',0),('savedDiagnosticReportAccepted',True),('maximumEvidenceAgeSeconds',True),('maximumEvidenceAgeSeconds',121)]:
            with self.subTest(field=field,value=value):
                plan=self.plan();plan['channel'][field]=value
                with self.assertRaises(module.PreflightError):module.validate_pending_trust(plan)
    def test_guest_hash_is_not_measured_workload(self):
        plan=self.plan();plan['workload']['guestReportedHashSatisfiesWorkloadProof']=True
        with self.assertRaises(module.PreflightError):module.validate_pending_trust(plan)

class PendingBrokerPathTests(unittest.TestCase):
    def plans(self):return {name:json.loads((module.ROOT/module.PLANS[name]).read_text()) for name in module.BROKER_PENDING_SPECS}
    def test_pending_path_only_returns_fixed_blockers(self):
        blockers=module.validate_pending_broker_path(self.plans())
        self.assertEqual(len(blockers),4)
        self.assertIn('HSM_SERIAL_ZERO_SUPPORTED_COMPATIBILITY_POLICY_REQUIRED',blockers)
    def test_all_records_mandatory(self):
        for name in module.BROKER_PENDING_SPECS:
            plans=self.plans();del plans[name]
            with self.subTest(name=name),self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
    def test_pending_flags_reject_boolean_and_integer_promotion(self):
        for name,spec in module.BROKER_PENDING_SPECS.items():
            for field in ('enabled','browser_acceptance','production_ready','credential_enrollment_enabled','live_signing_enabled')+spec[2]:
                for value in (True,0,1,None):
                    with self.subTest(name=name,field=field,value=value):
                        plans=self.plans();plans[name][field]=value
                        with self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
    def test_required_guards_cannot_be_omitted_or_coerced(self):
        for name,spec in module.BROKER_PENDING_SPECS.items():
            for field in spec[3]:
                for value in (False,1,None):
                    plans=self.plans();plans[name][field]=value
                    with self.subTest(name=name,field=field,value=value),self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
    def test_five_platforms_and_browser_remain_pending(self):
        for name in module.BROKER_PENDING_SPECS:
            for platform in ('windows','linux','android','ios','macos'):
                for value in (True,0):
                    plans=self.plans();plans[name]['platform_acceptance'][platform]=value
                    with self.subTest(name=name,platform=platform,value=value),self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
                plans=self.plans();del plans[name]['platform_acceptance'][platform]
                with self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
    def test_unknown_fields_or_missing_platforms_rejected(self):
        for name in module.BROKER_PENDING_SPECS:
            plans=self.plans();plans[name]['automatic_deployment_allowed']=True
            with self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
            plans=self.plans();plans[name]['platform_acceptance']['browser']=False
            with self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
    def test_protocol_or_evidence_substitution_rejected(self):
        for name,spec in module.BROKER_PENDING_SPECS.items():
            for field in ('feature','completion_matrix','title')+tuple(spec[4]):
                plans=self.plans();plans[name][field]='unreviewed'
                with self.subTest(name=name,field=field),self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
    def test_malformed_hash_or_unbounded_advisory_data_rejected(self):
        for name,spec in module.BROKER_PENDING_SPECS.items():
            for field in spec[5]:
                for value in ('a'*63,'A'*64,True,None):
                    plans=self.plans();plans[name][field]=value
                    with self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)
            for value in ([],['x']*17,['x'*513],[{}]):
                plans=self.plans();plans[name]['remaining']=value
                with self.assertRaises(module.PreflightError):module.validate_pending_broker_path(plans)

class HsmRetrievalSemanticsTests(unittest.TestCase):
    def test_legacy_absence_is_no_freshness_grant(self):
        self.assertIsNone(module.validate_hsm_retrieval_semantics({}))
    def test_explicit_pending_semantics_are_not_approval(self):
        self.assertIsNone(module.validate_hsm_retrieval_semantics(dict(attestation_statement_origin='key_creation_operation',
            retrieval_proves_current_hsm_state=False,retrieval_timestamp_is_attestation_timestamp=False,
            challenge_bound_hsm_statement_obtained=False,manufacturer_bulletin_enrollment_accepted=False)))
    def test_forged_freshness_and_boolean_coercion_denied(self):
        for field in ('retrieval_proves_current_hsm_state','retrieval_timestamp_is_attestation_timestamp',
                'challenge_bound_hsm_statement_obtained','manufacturer_bulletin_enrollment_accepted'):
            for value in (True,0,1,None,'true'):
                with self.subTest(field=field,value=value),self.assertRaises(module.PreflightError):module.validate_hsm_retrieval_semantics({field:value})
    def test_incompatible_statement_origin_denied(self):
        for origin in ('GetAttributes_NOW','retrieval_time',None,{},True):
            with self.subTest(origin=origin),self.assertRaises(module.PreflightError):module.validate_hsm_retrieval_semantics({'attestation_statement_origin':origin})

class RolloutJsonBoundaryTests(unittest.TestCase):
    def test_numeric_overflow_and_constants_denied_at_every_depth(self):
        for token in ('1e999','-1e999','NaN','Infinity','-Infinity'):
            for raw in ('{"x":'+token+'}', '{"x":[{"y":'+token+'}]}'):
                with self.subTest(raw=raw),self.assertRaisesRegex(module.PreflightError,'NONFINITE_JSON'):
                    module.parse_rollout_json(raw.encode())
    def test_finite_numbers_and_bom_remain_supported(self):
        self.assertEqual(module.parse_rollout_json(b'\xef\xbb\xbf{"x":1.25,"y":-2e3,"z":123}'),
                         {'x':1.25,'y':-2000.0,'z':123})
    def test_nesting_boundary_and_deep_inputs(self):
        raw=b'{"x":'+b'['*63+b'0'+b']'*63+b'}'
        self.assertIsInstance(module.parse_rollout_json(raw),dict)
        for nesting in (64,1000,10000):
            raw=b'{"x":'+b'['*nesting+b'0'+b']'*nesting+b'}'
            with self.subTest(nesting=nesting),self.assertRaisesRegex(module.PreflightError,'JSON_NESTING_LIMIT'):
                module.parse_rollout_json(raw)
    def test_string_brackets_quotes_and_backslashes_do_not_count(self):
        value={'text':'[{'*2000+'"\\"'+']}'*2000,'nested':{'ok':True}}
        self.assertEqual(module.parse_rollout_json(json.dumps(value).encode()),value)
    def test_duplicate_fields_including_escaped_and_nested_denied(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":1,"\\u0078":2}',b'{"x":[{"y":1,"y":2}]}'):
            with self.subTest(raw=raw),self.assertRaisesRegex(module.PreflightError,'DUPLICATE_JSON_FIELD'):
                module.parse_rollout_json(raw)
    def test_malformed_encoding_syntax_and_top_level_denied(self):
        for raw in (b'\xff',b'{',b'{"x":"\\"}',b'{"x":]}',b'{}{}',b'[]',b'null',b'1',b'{"x":'+b'9'*5000+b'}'):
            with self.subTest(raw=raw),self.assertRaises(module.PreflightError):module.parse_rollout_json(raw)
    def test_size_and_bytes_type_required(self):
        for raw in (None,'{}',bytearray(b'{}'),b'',b' '*(1024*1024+1)):
            with self.subTest(kind=type(raw).__name__),self.assertRaises(module.PreflightError):module.parse_rollout_json(raw)

class GuestInventoryBoundaryTests(unittest.TestCase):
    def test_scoped_active_state_is_only_diagnostic(self):
        self.assertEqual(module.observed_active_units({'services':[{'unit':'imortal-public-web.service','state':{'ActiveState':'active'}}]}),1)
        self.assertEqual(module.observed_active_units({'services':[]}),0)
    def test_malformed_or_unbounded_inventory_denied(self):
        for guest in (None,{}, {'services':None},{'services':[{}]*257},{'services':[None]},{'services':[{'unit':'../secret','state':{'ActiveState':'active'}}]},{'services':[{'unit':'test.service','state':{'ActiveState':True}}]}):
            with self.subTest(guest=guest):
                with self.assertRaises(module.PreflightError):module.observed_active_units(guest)
    def test_duplicate_units_denied(self):
        row={'unit':'test.service','state':{'ActiveState':'active'}}
        with self.assertRaises(module.PreflightError):module.observed_active_units({'services':[row,row]})

if __name__=='__main__':unittest.main()
