"""I_Mortal public service-agent pattern fixtures; no real cloud queries."""
import importlib.util,json,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('managed_identity_inspection',ROOT/'scripts/I_Mortal-inspect-managed-identities.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class ManagedIdentityTests(unittest.TestCase):
    def fixture(self):
        project={'projectId':module.PROJECT,'projectNumber':'123456789'}
        policy={'bindings':[{'role':role,'members':[pattern.format(number=project['projectNumber'])]} for role,pattern in module.PATTERNS.items()]}
        return project,policy
    def test_exact_project_patterns_match_without_echoing_identity(self):
        project,policy=self.fixture();rows=module.compare_bindings(project,policy);self.assertTrue(all(r['exact_documented_project_pattern_match'] for r in rows));self.assertNotIn('123456789',json.dumps(rows));self.assertTrue(all(r['runtime_impersonation_denial_verified'] is False for r in rows))
    def test_other_project_number_does_not_match(self):
        project,policy=self.fixture();project['projectNumber']='987654321';self.assertFalse(any(r['exact_documented_project_pattern_match'] for r in module.compare_bindings(project,policy)))
    def test_lookalike_email_domain_is_not_accepted(self):
        project,policy=self.fixture();policy['bindings'][0]['members'][0]+='.example.invalid';self.assertFalse(module.compare_bindings(project,policy)[0]['exact_documented_project_pattern_match'])
    def test_extra_member_or_duplicate_binding_requires_review(self):
        project,policy=self.fixture();policy['bindings'][0]['members'].append('user:PUBLIC_FIXTURE');self.assertFalse(module.compare_bindings(project,policy)[0]['exact_documented_project_pattern_match'])
        project,policy=self.fixture();policy['bindings'].append(policy['bindings'][0]);self.assertFalse(module.compare_bindings(project,policy)[0]['exact_documented_project_pattern_match'])
    def test_bad_project_identity_denies(self):
        project,policy=self.fixture();project['projectId']='other'
        with self.assertRaises(ValueError):module.compare_bindings(project,policy)
    def test_empty_workforce_inventory_not_runtime_proof(self):
        project,policy=self.fixture()
        def run(args,**kwargs):
            if args[2:4]==['projects','describe']:data=project
            elif args[2:4]==['projects','get-iam-policy']:data=policy
            elif args[2:4]==['projects','get-ancestors']:data=[{'type':'project','id':module.PROJECT},{'type':'organization','id':'123'}]
            else:data=[]
            return SimpleNamespace(returncode=0,stdout=json.dumps(data).encode())
        result=module.collect(run);self.assertEqual(result['workforce_inventories'][0]['observed_pool_count'],0);self.assertFalse(result['effective_agent_token_denial_verified']);self.assertFalse(result['production_ready'])
if __name__=='__main__':unittest.main(verbosity=2)
