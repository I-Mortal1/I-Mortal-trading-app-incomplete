"""Portable fail-closed packaging policy tests; not runtime acceptance."""
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('control_v2_candidate',Path(__file__).with_name('assemble_control_v2_candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def base(self):return ({'protocol':'imortal-receiver-multi-root-candidate-v1','files':{str(i):{} for i in range(1153)},'production_entrypoint':None,'release_approved':False,'production_ready':False,'live_signing_enabled':False,'complete_runtime_accepted':False,'full_identifier_obfuscation':False,'required_roles':{n:{} for n in set(m.b.ROLES)|{'native_guardian_archive','native_control_composition_archive','compiled_principal_hold','native_authority_build_archive','go_authority_build_archive'}}},)
    def test_exact_base(self):m.validate_base(*self.base())
    def test_activation_denied(self):
        for key in ('production_ready','live_signing_enabled','complete_runtime_accepted','full_identifier_obfuscation'):
            v=self.base()[0];v[key]=True;self.assertRaises(ValueError,m.validate_base,v)
    def test_missing_flags_denied(self):
        v=self.base()[0];v.pop('production_ready');self.assertRaises(ValueError,m.validate_base,v)
    def test_entrypoint_denied(self):
        v=self.base()[0];v['production_entrypoint']='operator';self.assertRaises(ValueError,m.validate_base,v)
    def test_approval_denied(self):
        v=self.base()[0];v['release_approved']=True;self.assertRaises(ValueError,m.validate_base,v)
    def test_runtime_activation_denied(self):
        for key in ('production_ready','live_signing_enabled'):
            v=self.base()[0];v[key]=True;self.assertRaises(ValueError,m.validate_base,v)
    def test_wrong_base_count_denied(self):
        v=self.base()[0];v['files'].pop('0');self.assertRaises(ValueError,m.validate_base,v)
    def test_wrong_roles_denied(self):
        v=self.base()[0];v['required_roles'].pop('native_guardian_archive');self.assertRaises(ValueError,m.validate_base,v)
    def test_wrong_protocol_denied(self):
        v=self.base()[0];v['protocol']='other';self.assertRaises(ValueError,m.validate_base,v)
    def test_renamed_role_denied(self):
        v=self.base()[0];v['required_roles'].pop('native_guardian_archive');v['required_roles']['operator']={};self.assertRaises(ValueError,m.validate_base,v)
    def test_collisions_denied(self):
        for name in (m.NATIVE,):
            v=self.base()[0];v['files'].pop('0');v['files'][name]={};self.assertRaises(ValueError,m.validate_base,v)
    def test_exact_members(self):m.validate_members([n+'.o' for n in m.MODULES])
    def test_duplicate_member_denied(self):self.assertRaises(ValueError,m.validate_members,[m.MODULES[0]+'.o']*len(m.MODULES))
    def test_fixture_member_denied(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES[:-1]]+['test_fixture.o'])
    def test_missing_member_denied(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES[:-1]])
    def test_extra_member_denied(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES]+['operator.o'])
if __name__=='__main__':unittest.main()
