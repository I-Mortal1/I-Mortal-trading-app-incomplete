"""I_Mortal root identity source review; no native build/kernel acceptance."""
from pathlib import Path
import unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
    def setUp(self):self.source=(BASE/'receiver_root_policy.c').read_text()
    def test_saved_and_effective_ids_match_approved_nonroot_identity(self):
        for term in ('getresuid(&real_uid,&effective_uid,&saved_uid)',
            'getresgid(&real_gid,&effective_gid,&saved_gid)','real_uid!=uid','effective_uid!=uid',
            'saved_uid!=uid','real_gid!=gid','effective_gid!=gid','saved_gid!=gid','!uid||!gid'):
            self.assertIn(term,self.source)
    def test_group_check_is_bounded_and_rejects_extra_authority(self):
        for term in ('groups[2]','getgroups(2,groups)','count==0||(count==1&&groups[0]==gid)'):
            self.assertIn(term,self.source)
    def test_identity_is_checked_before_root_walk_and_at_return(self):
        self.assertLess(self.source.index('!fixed_identity(p.uid,p.gid)'),self.source.index('struct stat root,cwd'))
        self.assertIn('&&fixed_identity(p.uid,p.gid)&&capabilities();',self.source)
        self.assertEqual(self.source.count('fixed_identity(p.uid,p.gid)'),2)
    def test_both_native_roles_keep_closed_root_policy(self):
        self.assertIn('p.role!=IMORTAL_ROOT_NODE&&p.role!=IMORTAL_ROOT_PRINCIPAL',self.source)
        self.assertIn('p.role==IMORTAL_ROOT_NODE?511U:255U',self.source)
        self.assertNotIn('setuid(',self.source);self.assertNotIn('setgid(',self.source)
if __name__=='__main__':unittest.main()
