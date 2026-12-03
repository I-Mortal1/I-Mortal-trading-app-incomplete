"""Portable fail-closed packaging policy tests; not runtime acceptance."""
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('authority_candidate',Path(__file__).with_name('assemble_authority_candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def base(self):return ({k:False for k in ('enabled','production_ready','live_signing_enabled','credential_enrollment_enabled')},{'protocol':'imortal-receiver-multi-root-candidate-v1','files':{str(i):{} for i in range(1151)},'production_entrypoint':None,'release_approved':False,'production_ready':False,'live_signing_enabled':False,'required_roles':{n:{} for n in set(m.b.ROLES)|{'native_guardian_archive','native_control_composition_archive','compiled_principal_hold'}}})
    def test_exact_base(self):m.validate_base(*self.base())
    def test_activation_denied(self):
        for key in ('enabled','production_ready','live_signing_enabled','credential_enrollment_enabled'):
            p,v=self.base();p[key]=True;self.assertRaises(ValueError,m.validate_base,p,v)
    def test_missing_flags_denied(self):
        p,v=self.base();p.pop('enabled');self.assertRaises(ValueError,m.validate_base,p,v)
    def test_entrypoint_denied(self):
        p,v=self.base();v['production_entrypoint']='operator';self.assertRaises(ValueError,m.validate_base,p,v)
    def test_approval_denied(self):
        p,v=self.base();v['release_approved']=True;self.assertRaises(ValueError,m.validate_base,p,v)
    def test_runtime_activation_denied(self):
        for key in ('production_ready','live_signing_enabled'):
            p,v=self.base();v[key]=True;self.assertRaises(ValueError,m.validate_base,p,v)
    def test_wrong_base_count_denied(self):
        p,v=self.base();v['files'].pop('0');self.assertRaises(ValueError,m.validate_base,p,v)
    def test_wrong_roles_denied(self):
        p,v=self.base();v['required_roles'].pop('native_guardian_archive');self.assertRaises(ValueError,m.validate_base,p,v)
    def test_wrong_protocol_denied(self):
        p,v=self.base();v['protocol']='other';self.assertRaises(ValueError,m.validate_base,p,v)
    def test_renamed_role_denied(self):
        p,v=self.base();v['required_roles'].pop('native_guardian_archive');v['required_roles']['operator']={};self.assertRaises(ValueError,m.validate_base,p,v)
    def test_collisions_denied(self):
        for name in (m.NATIVE,m.GO):
            p,v=self.base();v['files'].pop('0');v['files'][name]={};self.assertRaises(ValueError,m.validate_base,p,v)
    def test_exact_members(self):m.validate_members([n+'.o' for n in m.MODULES])
    def test_duplicate_member_denied(self):self.assertRaises(ValueError,m.validate_members,[m.MODULES[0]+'.o']*42)
    def test_fixture_member_denied(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES[:-1]]+['test_fixture.o'])
    def test_missing_member_denied(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES[:-1]])
    def test_extra_member_denied(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES]+['operator.o'])
if __name__=='__main__':unittest.main()
