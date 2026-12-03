"""I_Mortal public role fixtures only; no real IAM/credentials queried."""
import importlib.util,json,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('public_role_inspection',ROOT/'scripts/I_Mortal-inspect-role-permissions.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class RolePermissionInspectionTests(unittest.TestCase):
    def test_permissions_flagged_without_claiming_effective_access(self):
        row=module.permission_summary({'includedPermissions':['iam.serviceAccounts.getAccessToken','resourcemanager.projects.setIamPolicy','public.read']})
        self.assertEqual(row['potential_token_or_impersonation_permissions'],['iam.serviceAccounts.getAccessToken']);self.assertEqual(row['potential_policy_or_runtime_change_permission_count'],1);self.assertFalse(row['effective_access_evaluated'])
    def test_documented_fully_qualified_permissions_are_reviewed(self):
        row=module.permission_summary({'includedPermissions':['iam.googleapis.com/workforcePoolProviders.create','iam.googleapis.com/serviceAccounts.getAccessToken']})
        self.assertEqual(row['potential_token_or_impersonation_permissions'],['iam.googleapis.com/serviceAccounts.getAccessToken']);self.assertEqual(row['potential_policy_or_runtime_change_permission_count'],1)
    def test_documented_partner_namespace_is_not_token_authority(self):
        row=module.permission_summary({'includedPermissions':['cloudonefs.isiloncloud.com/clusters.create']})
        self.assertEqual(row['external_permission_namespace_count'],1);self.assertEqual(row['potential_token_or_impersonation_permissions'],[]);self.assertFalse(row['effective_access_evaluated'])
    def test_invalid_or_deleted_role_not_empty(self):
        for value in [None,{}, {'deleted':True,'includedPermissions':['public.read']},{'includedPermissions':[]},{'includedPermissions':['public.read','public.read']}]:
            with self.assertRaises(ValueError):module.permission_summary(value)
    def test_cross_project_or_unobserved_org_role_denied(self):
        for role in ['projects/other/roles/Custom','organizations/999/roles/Custom','--public-bad-flag','roles/../../private']:
            with self.assertRaises(ValueError):module.role_command(role,{'123'})
        self.assertEqual(module.role_command('organizations/123/roles/Custom',{'123'})[-1],'--organization=123')
        self.assertEqual(module.role_command('projects/'+module.PROJECT+'/roles/Custom',set())[-1],'--project='+module.PROJECT)
        self.assertEqual(module.role_command('roles/owner',set()),['iam','roles','describe','roles/owner'])
    def test_principal_types_do_not_approve_identity(self):
        self.assertEqual(module.principal_kind('user:PUBLIC_USER'),'user');self.assertEqual(module.principal_kind('serviceAccount:PUBLIC_SERVICE'),'service_account');self.assertEqual(module.principal_kind('allUsers'),'public')
    def test_unavailable_policies_do_not_establish_denial(self):
        value=module.collect(lambda *args,**kwargs:SimpleNamespace(returncode=1,stdout=b'',stderr=b'PUBLIC_ERROR_CANARY'))
        self.assertFalse(value['hierarchy_available']);self.assertFalse(value['effective_agent_token_denial_verified']);self.assertIsNone(value.get('all_role_definitions_available'));self.assertNotIn('PUBLIC_ERROR_CANARY',json.dumps(value))
    def test_role_expansion_never_echoes_member_identity(self):
        def run(args,**kwargs):
            if args[2:4]==['projects','get-ancestors']:data=[{'type':'project','id':module.PROJECT}]
            elif args[2:4]==['projects','get-iam-policy']:data={'bindings':[{'role':'roles/publicFixture','members':['serviceAccount:PUBLIC_MEMBER_CANARY']}]}
            else:data={'includedPermissions':['iam.serviceAccounts.signJwt']}
            return SimpleNamespace(returncode=0,stdout=json.dumps(data).encode())
        value=module.collect(run);self.assertTrue(value['all_role_definitions_available']);self.assertNotIn('PUBLIC_MEMBER_CANARY',json.dumps(value));self.assertFalse(value['principals_approved_as_operator_or_workload'])
if __name__=='__main__':unittest.main(verbosity=2)
