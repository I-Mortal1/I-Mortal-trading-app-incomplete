"""Portable closed archive/base policy checks; no tools, builds or deployment."""
import copy,importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('guardian_candidate',Path(__file__).with_name('assemble_guardian_candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def test_exact_production_members(self):m.validate_members([s+'.c.o' for s in m.MODULES])
    def test_duplicate_member_denies(self):self.assertRaises(ValueError,m.validate_members,[m.MODULES[0]+'.c.o']*6)
    def test_fixture_member_denies(self):self.assertRaises(ValueError,m.validate_members,[s+'.c.o' for s in m.MODULES]+['test.o'])
    def test_missing_member_denies(self):self.assertRaises(ValueError,m.validate_members,[s+'.c.o' for s in m.MODULES[:-1]])
    def base(self):return ({k:False for k in ['enabled','production_ready','live_signing_enabled','credential_enrollment_enabled']},{'protocol':'imortal-receiver-multi-root-candidate-v1','production_ready':False,'live_signing_enabled':False,'production_entrypoint':None,'files':{str(i):{} for i in range(1148)},'required_roles':{k:{} for k in m.b.ROLES}})
    def test_disabled_exact_base(self):m.validate_base(*self.base())
    def test_promoted_base_denies(self):
        p,v=self.base();p['enabled']=True;self.assertRaises(ValueError,m.validate_base,p,v)
    def test_entrypoint_denies(self):
        p,v=self.base();v['production_entrypoint']='/operator';self.assertRaises(ValueError,m.validate_base,p,v)
    def test_base_collision_denies(self):
        p,v=self.base();v['files'][m.DEST]={};self.assertRaises(ValueError,m.validate_base,p,v)
if __name__=='__main__':unittest.main()
