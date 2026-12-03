"""I_Mortal five-platform workflow fixtures; no build, credentials or admission."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
CHECKER = ROOT/'deployment/production-completion/check_platform_completion.py'
sys.path.insert(0, str(CHECKER.parent))
try:
    spec = importlib.util.spec_from_file_location('I_Mortal_broker_platform_checker', CHECKER)
    checker = importlib.util.module_from_spec(spec); spec.loader.exec_module(checker)
finally:
    sys.path.pop(0)


class BrokerPlatformGateTests(unittest.TestCase):
    def template(self):
        return json.loads((ROOT/checker.BROKER_MATRIX).read_text(encoding='utf-8'))
    def policy(self):
        return json.loads((ROOT/checker.POLICY).read_text(encoding='utf-8'))
    def fixture_check(self, change=None, change_policy=None):
        with tempfile.TemporaryDirectory(prefix='I_Mortal-public-gate-') as directory:
            root = Path(directory)
            source = b'# public workflow fixture; not implementation acceptance\n'
            evidence = b'{"production_ready":false}\n'
            for name, data in [('components/fixture.py', source), ('artifacts/fixture.json', evidence)]:
                path=root/name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
            matrix = self.template()
            for row in matrix['platforms'].values():
                row['implementation']={'components/fixture.py':hashlib.sha256(source).hexdigest()}
                row['evidence']={'artifacts/fixture.json':hashlib.sha256(evidence).hexdigest()}
            policy=self.policy()
            if change: change(matrix)
            if change_policy: change_policy(policy)
            for name, value in [(checker.POLICY, policy), (checker.BROKER_MATRIX, matrix)]:
                path=root/name; path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(value), encoding='utf-8')
            return checker.check(root, checker.BROKER_MATRIX)

    def test_real_pending_matrix_names_all_five_and_grants_nothing(self):
        result=checker.check(ROOT, checker.BROKER_MATRIX)
        self.assertTrue(result['evidence_consistent'])
        self.assertFalse(result['completion_allowed']); self.assertFalse(result['production_ready'])
        self.assertEqual(set(result['platform_results']), {'windows','linux','android','ios','macos'})
        self.assertTrue(all(not row['complete'] for row in result['platform_results'].values()))

    def test_missing_any_platform_rejected(self):
        for platform in checker.PLATFORMS:
            with self.subTest(platform=platform):
                self.assertFalse(self.fixture_check(lambda m: m['platforms'].pop(platform))['evidence_consistent'])

    def test_one_platform_pass_does_not_complete_feature(self):
        def change(matrix):
            row=matrix['platforms']['windows']
            row['controls']=dict.fromkeys(row['controls'], 'implemented')
            row['checks']=dict.fromkeys(row['checks'], 'passed')
            row['completion_claimed']=True
        result=self.fixture_check(change)
        self.assertTrue(result['evidence_consistent']); self.assertFalse(result['completion_allowed'])
        self.assertTrue(any(item.startswith('ios:') for item in result['blockers']))

    def test_omitted_required_check_or_premature_feature_claim_rejected(self):
        result=self.fixture_check(lambda m: m['platforms']['android']['checks'].pop('device_acceptance'))
        self.assertFalse(result['evidence_consistent'])
        result=self.fixture_check(lambda m: m.update(completion_claimed=True))
        self.assertFalse(result['evidence_consistent'])

    def test_policy_cannot_remove_device_requirement(self):
        result=self.fixture_check(change_policy=lambda p: p['features']['isolated-broker-channel']['checks'].remove('device_acceptance'))
        self.assertFalse(result['evidence_consistent'])

    def test_aggregate_audit_includes_broker_matrix(self):
        tree=ast.parse(CHECKER.read_text(encoding='utf-8'))
        function=next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name=='audit_progress')
        calls=[ast.unparse(n) for n in ast.walk(function) if isinstance(n,ast.Call)]
        self.assertIn('check(root, BROKER_MATRIX)', calls)

    def test_profile_count_stays_bounded_after_adding_this_feature(self):
        self.assertLessEqual(len(self.policy()['features']),66)
        def fill(policy,count):
            while len(policy['features'])<count:
                name='public-profile-'+str(len(policy['features']))
                policy['features'][name]=copy.deepcopy(policy['features']['isolated-broker-channel'])
        self.assertTrue(self.fixture_check(change_policy=lambda p:fill(p,66))['evidence_consistent'])
        result=self.fixture_check(change_policy=lambda p:fill(p,67))
        self.assertFalse(result['evidence_consistent'])


if __name__ == '__main__': unittest.main(verbosity=2)
