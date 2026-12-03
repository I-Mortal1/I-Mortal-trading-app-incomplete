"""I_Mortal fixed cloud metadata inspection fixtures; never execute gcloud."""
import importlib.util,json,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('public_identity_inspection',ROOT/'scripts/I_Mortal-inspect-cloud-identity.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class CloudIdentityInspectionTests(unittest.TestCase):
    def fixture(self,iam=None,pools=None,vm=None):
        calls=[]
        def run(args,**options):
            calls.append(args)
            data=(iam if iam is not None else {}) if args[2]=='projects' else ((pools if pools is not None else []) if args[2]=='iam' else (vm if vm is not None else {}))
            return SimpleNamespace(returncode=0,stdout=json.dumps(data).encode())
        return module.collect(run),calls
    def test_query_errors_are_unknown_and_redacted(self):
        value=module.collect(lambda *args,**kwargs:SimpleNamespace(returncode=1,stdout=b'',stderr=b'PUBLIC_ERROR_CANARY'))
        self.assertTrue(all(row['available'] is False for row in value['queries'].values()))
        self.assertNotIn('PUBLIC_ERROR_CANARY',json.dumps(value))
    def test_empty_project_observation_is_not_effective_denial(self):
        value,_=self.fixture();self.assertEqual(value['queries']['identity_pools']['observed_pool_count'],0)
        self.assertFalse(value['effective_federation_denial_verified']);self.assertFalse(value['production_ready'])
    def test_members_are_not_returned_as_raw_metadata(self):
        value,_=self.fixture(iam={'bindings':[{'role':'roles/iam.serviceAccountTokenCreator','members':['PUBLIC_MEMBER_CANARY']}]})
        self.assertEqual(value['queries']['project_iam']['review_role_binding_counts']['roles/iam.serviceAccountTokenCreator'],1)
        self.assertNotIn('PUBLIC_MEMBER_CANARY',json.dumps(value))
    def test_only_fixed_read_only_query_verbs(self):
        _,calls=self.fixture();self.assertEqual(len(calls),3)
        self.assertEqual([args[2:4] for args in calls],[['projects','get-iam-policy'],['iam','workload-identity-pools'],['compute','instances']])
        for args in calls:self.assertIn('--verbosity=error',args);self.assertIn('--project='+module.PROJECT,args)
    def test_malformed_observation_not_reported_empty(self):
        value,_=self.fixture(pools=['invalid-public-fixture'])
        self.assertFalse(value['queries']['identity_pools']['available']);self.assertNotIn('observed_pool_count',value['queries']['identity_pools'])
if __name__=='__main__':unittest.main(verbosity=2)
