"""I_Mortal pure metadata policy tests; no OS guard mocks or store creation."""
import stat,unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.private_sqlite import _check_private_ancestor as check
class Tests(unittest.TestCase):
    def test_other_account_ancestor_denied(self):
        with self.assertRaises(CustodyDenied):check(stat.S_IFDIR|0o755,9999,1234)
    def test_group_and_world_writable_ancestors_denied(self):
        for permissions in (0o775,0o777):
            with self.assertRaises(CustodyDenied):check(stat.S_IFDIR|permissions,1234,1234)
    def test_user_owned_sticky_directory_does_not_bypass_denial(self):
        with self.assertRaises(CustodyDenied):check(stat.S_IFDIR|stat.S_ISVTX|0o777,1234,1234)
    def test_root_owned_sticky_ancestor_is_permitted(self):check(stat.S_IFDIR|stat.S_ISVTX|0o777,0,1234)
    def test_root_and_current_owner_nonwritable_ancestors_permitted(self):
        for owner in (0,1234):check(stat.S_IFDIR|0o755,owner,1234)
    def test_symlink_and_nondirectory_ancestors_denied(self):
        for kind in (stat.S_IFLNK,stat.S_IFREG):
            with self.assertRaises(CustodyDenied):check(kind|0o700,1234,1234)
    def test_active_metadata_and_boolean_ids_denied(self):
        with self.assertRaises(CustodyDenied):check(stat.S_IFDIR|0o755,True,1234)
        with self.assertRaises(CustodyDenied):check(object(),0,1234)
if __name__=='__main__':unittest.main()
