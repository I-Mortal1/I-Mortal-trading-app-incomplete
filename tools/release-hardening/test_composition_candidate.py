"""Portable rejection checks; no native tools, deployment or real authorities."""
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('composition_candidate',Path(__file__).with_name('assemble_composition_candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def base(self):return ({k:False for k in ['enabled','production_ready','live_signing_enabled','credential_enrollment_enabled']},{'protocol':'imortal-receiver-multi-root-candidate-v1','files':{str(i):{} for i in range(1149)},'production_entrypoint':None,'release_approved':False,'production_ready':False,'live_signing_enabled':False,'required_roles':{k:{} for k in set(m.b.ROLES)|{'native_guardian_archive'}}})
    def test_exact_base(self):m.validate_base(*self.base())
    def test_activation_denies(self):
        for key in ['enabled','production_ready','live_signing_enabled','credential_enrollment_enabled']:
            p,v=self.base();p[key]=True;self.assertRaises(ValueError,m.validate_base,p,v)
    def test_approval_denies(self):
        p,v=self.base();v['release_approved']=True;self.assertRaises(ValueError,m.validate_base,p,v)
    def test_entrypoint_denies(self):
        p,v=self.base();v['production_entrypoint']='/operator';self.assertRaises(ValueError,m.validate_base,p,v)
    def test_collision_denies(self):
        for destination in [m.NATIVE,m.PRINCIPAL]:
            p,v=self.base();v['files'].pop('0');v['files'][destination]={};self.assertRaises(ValueError,m.validate_base,p,v)
    def test_missing_guardian_denies(self):
        p,v=self.base();v['required_roles'].pop('native_guardian_archive');self.assertRaises(ValueError,m.validate_base,p,v)
    def test_wrong_file_count_denies(self):
        p,v=self.base();v['files'].pop('0');self.assertRaises(ValueError,m.validate_base,p,v)
    def test_exact_members(self):m.validate_members([n+'.o' for n in m.MODULES])
    def test_duplicate_member_denies(self):self.assertRaises(ValueError,m.validate_members,[m.MODULES[0]+'.o']*len(m.MODULES))
    def test_fixture_member_denies(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES]+['test.o'])
    def test_missing_member_denies(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES[:-1]])
    def test_renamed_member_denies(self):self.assertRaises(ValueError,m.validate_members,[n+'.o' for n in m.MODULES[:-1]]+['operator.o'])
if __name__=='__main__':unittest.main()
