"""I_Mortal public lease/profile binding; synthetic authority only."""
import unittest
from inspection_fixture import connection_inspector
from imortal_custody.common import CustodyDenied

class Tests(unittest.TestCase):
    def scope(self):return dict(subject_digest='1'*64,request_digest='2'*64,origin_digest='3'*64,challenge_digest='4'*64)
    def test_old_lease_denied_after_policy_or_workload_change(self):
        for field in ('policy','workload'):
            with self.subTest(field=field):
                inspector=connection_inspector(lambda:1000);scope=self.scope()
                lease=inspector.inspect(kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
                setattr(inspector,field,'f'*64)
                with self.assertRaises(CustodyDenied):inspector.revalidate(lease,kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
    def test_active_profile_value_denied_without_equality(self):
        inspector=connection_inspector(lambda:1000);scope=self.scope();calls=[]
        lease=inspector.inspect(kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
        class Active:
            def __eq__(self,other):calls.append('equality');return True
            def __ne__(self,other):calls.append('equality');return False
        inspector.policy=Active()
        with self.assertRaises(CustodyDenied):inspector.revalidate(lease,kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
        self.assertEqual(calls,[])
    def test_unchanged_profile_keeps_exact_lease_usable(self):
        inspector=connection_inspector(lambda:1000);scope=self.scope()
        lease=inspector.inspect(kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
        self.assertIs(inspector.revalidate(lease,kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True),True)
    def test_authorizer_profile_change_is_denied_before_current_service(self):
        inspector=connection_inspector(lambda:1000);scope=self.scope();calls=[]
        lease=inspector.inspect(kind='dex',scope=scope,value={'symbol':'ETH'},authorize=lambda:True)
        inspector.current=lambda *_:calls.append('current')or True
        def authorize():inspector.policy='f'*64;return True
        with self.assertRaises(CustodyDenied):inspector.revalidate(lease,kind='dex',scope=scope,value={'symbol':'ETH'},authorize=authorize)
        self.assertEqual(calls,[])

if __name__=='__main__':unittest.main()
