"""I_Mortal public fixture evidence finalization; no builds or signing."""
import hashlib,importlib.util,json,tempfile,unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
producer=load('managed_evidence_producer',ROOT/'tools/refresh-managed-authentication.py')
review=load('managed_evidence_review',ROOT/'deployment/registration-core/activation/check-registration-readiness.py')

class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name);self.out=self.root/'out';self.out.mkdir();self.work=self.root/'work'
        originals=self.work/'maps/pre-transform-candidate';originals.mkdir(parents=True)
        self.entries={}
        for name in review.MODULES:
            raw=b'PUBLIC ORIGINAL FIXTURE '+name.encode();(originals/name).write_bytes(raw)
            self.entries[name]={'source':hashlib.sha256(raw).hexdigest(),'candidate':'a'*64}
        self.counts={}
        for suite in review.SUITES:
            labels=review.MANAGED_SUMMARY_PROFILES[suite]
            (self.out/(suite+'-transformed-tests.log')).write_text('\n'.join('Passed 2 '+label+' checks.' for label in sorted(labels))+'\n')
            self.counts[suite]={'checks':2*len(labels),'passed':True}
        self.report={'production_ready':False,'live_signing_enabled':False}
    def run_finalization(self):
        producer.finalize_software_evidence(self.out,self.work,{'modules':self.entries,'transformer_executable_sha256':'1'*64,'transformer_uses_retained_input_paths':True},self.counts,self.report,review)
    def test_exact_original_and_test_file_bindings(self):
        self.run_finalization();report=json.loads((self.out/'verification.json').read_text())
        self.assertEqual(set(report['pre_transform_module_sha256']),review.MODULES)
        for name,pin in report['pre_transform_module_sha256'].items():
            self.assertEqual(hashlib.sha256((self.out/'pre-transform-candidate'/name).read_bytes()).hexdigest(),pin)
        expected={'transformed-tests.json',*(suite+'-transformed-tests.log' for suite in review.SUITES)}
        self.assertEqual(set(report['transformed_test_evidence_sha256']),expected)
        for name,pin in report['transformed_test_evidence_sha256'].items():
            self.assertEqual(hashlib.sha256((self.out/name).read_bytes()).hexdigest(),pin)
        self.assertFalse(report['production_ready']);self.assertFalse(report['live_signing_enabled'])
        self.assertEqual(report['transformer_executable_sha256'],'1'*64)
    def test_changed_original_does_not_emit_report(self):
        (self.work/'maps/pre-transform-candidate'/next(iter(review.MODULES))).write_bytes(b'CHANGED PUBLIC FIXTURE')
        with self.assertRaisesRegex(ValueError,'RETAINED_MANAGED_MODULE_MISMATCH'):self.run_finalization()
        self.assertFalse((self.out/'verification.json').exists())
    def test_incomplete_module_set_denied(self):
        self.entries.pop(next(iter(self.entries)))
        with self.assertRaisesRegex(ValueError,'EXACT_MANAGED_MODULE_SET_REQUIRED'):self.run_finalization()
    def test_unknown_pair_field_denied(self):
        next(iter(self.entries.values()))['extra']='unreviewed'
        with self.assertRaisesRegex(ValueError,'EXACT_MANAGED_MODULE_PAIR_REQUIRED'):self.run_finalization()
    def test_wrong_suite_log_denied_before_original_copy(self):
        (self.out/'IMortal.AccountAuthentication.Tests-transformed-tests.log').write_text('Passed 2 durable native storage checks.\n')
        with self.assertRaises(ValueError):self.run_finalization()
        self.assertFalse((self.out/'pre-transform-candidate').exists())
    def test_existing_original_destination_not_overwritten(self):
        self.run_finalization();before=(self.out/'verification.json').read_bytes()
        with self.assertRaises(FileExistsError):self.run_finalization()
        self.assertEqual((self.out/'verification.json').read_bytes(),before)

    def test_existing_summary_preserved_before_any_writes(self):
        sentinel=b'PUBLIC HISTORICAL SUMMARY'
        (self.out/'transformed-tests.json').write_bytes(sentinel)
        with self.assertRaisesRegex(FileExistsError,'FRESH_MANAGED_EVIDENCE_OUTPUT_REQUIRED'):self.run_finalization()
        self.assertEqual((self.out/'transformed-tests.json').read_bytes(),sentinel)
        self.assertFalse((self.out/'pre-transform-candidate').exists())
        self.assertFalse((self.out/'verification.json').exists())

    def test_existing_report_preserved_before_any_writes(self):
        sentinel=b'PUBLIC HISTORICAL REPORT'
        (self.out/'verification.json').write_bytes(sentinel)
        with self.assertRaisesRegex(FileExistsError,'FRESH_MANAGED_EVIDENCE_OUTPUT_REQUIRED'):self.run_finalization()
        self.assertEqual((self.out/'verification.json').read_bytes(),sentinel)
        self.assertFalse((self.out/'pre-transform-candidate').exists())
        self.assertFalse((self.out/'transformed-tests.json').exists())

    def test_unsuccessful_or_ambiguous_suite_row_denied_before_writes(self):
        suite=next(iter(self.counts));original=self.counts[suite]
        invalid=[{'checks':2,'passed':False},{'checks':True,'passed':True},
                 {'checks':0,'passed':True},{'checks':10000001,'passed':True},
                 {'checks':2,'passed':1},{'checks':2,'passed':True,'extra':'unreviewed'},{}]
        for row in invalid:
            with self.subTest(row=row):
                self.counts[suite]=row
                with self.assertRaisesRegex(ValueError,'EXACT_SUCCESSFUL_MANAGED_SUITES_REQUIRED'):self.run_finalization()
                self.assertFalse((self.out/'pre-transform-candidate').exists())
                self.assertFalse((self.out/'verification.json').exists())
        self.counts[suite]=original

    def test_missing_or_extra_suite_denied(self):
        suite=next(iter(self.counts));self.counts.pop(suite)
        with self.assertRaisesRegex(ValueError,'EXACT_SUCCESSFUL_MANAGED_SUITES_REQUIRED'):self.run_finalization()
        self.counts['UnknownSuite']={'checks':2,'passed':True}
        with self.assertRaisesRegex(ValueError,'EXACT_SUCCESSFUL_MANAGED_SUITES_REQUIRED'):self.run_finalization()

    def test_dangling_summary_link_denied_without_creating_target(self):
        target=self.root/'absent-public-fixture.json'
        (self.out/'transformed-tests.json').symlink_to(target)
        with self.assertRaisesRegex(FileExistsError,'FRESH_MANAGED_EVIDENCE_OUTPUT_REQUIRED'):self.run_finalization()
        self.assertFalse(target.exists())
        self.assertFalse((self.out/'pre-transform-candidate').exists())

    def test_conflicting_report_tool_pin_denied_before_writes(self):
        self.report['transformer_executable_sha256']='2'*64
        with self.assertRaisesRegex(ValueError,'TRANSFORMER_INVENTORY_PIN_REQUIRED'):self.run_finalization()
        self.assertFalse((self.out/'pre-transform-candidate').exists())

class ProducerConsumerTests(unittest.TestCase):
    """Real finalizer/checker composition; shared-image dependency is a fixture."""
    def setUp(self):
        fixture_module=load('managed_composition_fixtures',ROOT/'deployment/registration-core/activation/test_registration_readiness.py')
        self.case=fixture_module.Tests('test_valid_fixture_is_consistent_not_approved')
        self.addCleanup(self.case.doCleanups);self.case.setUp()
        self.checker=fixture_module.m
        case=self.case;self.out=case.root/case.base;work=case.root/'private-work'
        (work/'maps').mkdir(parents=True)
        (self.out/'pre-transform-candidate').rename(work/'maps/pre-transform-candidate')
        (self.out/'transformed-tests.json').unlink();(self.out/'verification.json').unlink()
        report=dict(case.report)
        report.pop('pre_transform_module_sha256');report.pop('transformed_test_evidence_sha256')
        producer.finalize_software_evidence(self.out,work,case.inventory,case.results['suites'],report,self.checker)
        case.report=json.loads((self.out/'verification.json').read_text())
        case.publish()  # Bind only this temporary fixture's freshly emitted report.
    def deny(self):
        with self.assertRaises((ValueError,OSError)):self.checker.check_native(self.case.root)
    def test_fresh_producer_output_is_consistent_without_approval(self):
        result=self.checker.check_native(self.case.root)
        self.assertEqual(result['obfuscated_checks'],30)
        self.assertIs(result['production_issuer_enrolled'],False)
        self.assertIs(result['complete_managed_source_build_provenance_verified'],False)
        self.assertFalse(self.case.report['production_ready'])
        self.assertFalse(self.case.report['live_signing_enabled'])
    def test_emitted_original_tampering_denied(self):
        (self.out/'pre-transform-candidate'/next(iter(self.checker.MODULES))).write_bytes(b'CHANGED PUBLIC ORIGINAL')
        self.deny()
    def test_emitted_test_log_tampering_denied(self):
        (self.out/'IMortal.AccountAuthentication.Tests-transformed-tests.log').write_text('Passed 2 account-authentication checks. CHANGED\n')
        self.deny()
    def test_emitted_summary_tampering_denied(self):
        path=self.out/'transformed-tests.json';raw=json.loads(path.read_text())
        raw['suites']['IMortal.AccountAuthentication.Tests']['checks']+=1
        path.write_text(json.dumps(raw));self.deny()
    def test_candidate_tampering_denied(self):
        (self.out/'obfuscated-candidate'/next(iter(self.checker.MODULES))).write_bytes(b'CHANGED PUBLIC CANDIDATE')
        self.deny()

if __name__=='__main__':unittest.main()
