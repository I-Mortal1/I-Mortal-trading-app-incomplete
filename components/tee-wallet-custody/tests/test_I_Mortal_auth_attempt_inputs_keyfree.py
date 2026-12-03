"""I_Mortal public auth-attempt input boundary; no keys, providers or storage."""
import unittest
from imortal_custody.auth_attempts import ProtectedAuthAttempts
from imortal_custody.common import CustodyDenied

class Tests(unittest.TestCase):
    def policy(self,namespace='email'):
        return ProtectedAuthAttempts(journal=self.bound_policy()[1],namespace=namespace,actions=frozenset({'verify'}),
            window_seconds=60,account_limit=2,device_limit=1,clock=lambda:1000)
    def request(self):return dict(subject=dict(account_ref='1'*64,device_ref='2'*64,
        session_ref='3'*64,grant_ref='4'*64),action='verify',intent_ref='5'*64,now=1000)
    def test_subject_copy_hook_denied_without_execution(self):
        calls=[]
        class Active:
            def __deepcopy__(self,memo):calls.append('copy');return {}
        request=self.request();request['subject']=Active()
        with self.assertRaises(CustodyDenied):self.policy().reserve(**request,authorize=lambda:calls.append('authorize'))
        self.assertEqual(calls,[])
    def test_action_hash_hook_denied_without_execution(self):
        calls=[]
        class Active:
            def __hash__(self):calls.append('hash');return 0
        request=self.request();request['action']=Active()
        with self.assertRaises(CustodyDenied):self.policy().reserve(**request,authorize=lambda:calls.append('authorize'))
        self.assertEqual(calls,[])
    def test_namespace_hash_hook_denied_without_execution(self):
        calls=[]
        class Active:
            def __hash__(self):calls.append('hash');return 0
        with self.assertRaises(CustodyDenied):self.policy(Active())
        self.assertEqual(calls,[])
    def bound_policy(self):
        class Journal:
            def __init__(self):self.calls=[];self.rows={}
            def _append(self,make):
                self.calls.append('append');row=make(self.rows);self.rows[row['request_id']]=row;return row
            def current(self,slot):self.calls.append('read');return self.rows.get(slot)
        journal=Journal()
        policy=ProtectedAuthAttempts(journal=journal,namespace='email',actions=frozenset({'verify'}),
            window_seconds=60,account_limit=2,device_limit=1,clock=lambda:1000)
        return policy,journal
    def test_false_authorization_does_not_access_storage(self):
        policy,journal=self.bound_policy()
        with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=lambda:False)
        self.assertEqual(journal.calls,[])
    def test_authorization_cannot_replace_storage(self):
        policy,journal=self.bound_policy();other_policy,other=self.bound_policy()
        def authorize():policy.journal=other
        with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=authorize)
        self.assertEqual(journal.calls,[]);self.assertEqual(other.calls,[])
    def test_authorization_cannot_change_limits_or_namespace(self):
        for field,value in (('account_limit',100),('device_limit',100),('namespace','password')):
            policy,journal=self.bound_policy()
            def authorize():setattr(policy,field,value)
            with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=authorize)
            self.assertEqual(journal.calls,[])
    def test_normal_authorization_preserves_reservation(self):
        policy,journal=self.bound_policy()
        self.assertIs(policy.reserve(**self.request(),authorize=lambda:None),True)
        self.assertEqual(len(journal.rows),1)
    def test_missing_append_and_readback_cannot_acknowledge_attempt(self):
        policy,journal=self.bound_policy();journal._append=lambda make:None;journal.current=lambda slot:None
        # Model initially installed faulty trusted ports, not a runtime rebind.
        policy._methods=(journal._append,journal.current)
        with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=lambda:None)
        self.assertEqual(journal.rows,{})
    def test_readback_equality_hook_never_claims_attempt(self):
        policy,journal=self.bound_policy();calls=[]
        class Active:
            def __ne__(self,other):calls.append('equality');return False
        journal.current=lambda slot:Active()
        policy._methods=(journal._append,journal.current)
        with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=lambda:None)
        self.assertEqual(calls,[])
    def test_rewritten_record_with_matching_readback_is_denied(self):
        policy,journal=self.bound_policy()
        def append(make):
            row=make(journal.rows);row['entries']=[];journal.rows[row['request_id']]=row;return row
        journal._append=append
        policy._methods=(journal._append,journal.current)
        with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=lambda:None)
    def test_active_projection_never_executes_values_hook(self):
        policy,journal=self.bound_policy();calls=[]
        class ActiveRows(dict):
            def values(self):calls.append('values');return []
        journal.rows=ActiveRows()
        with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=lambda:None)
        self.assertEqual(calls,[])
    def test_malformed_stored_history_denies_new_attempt(self):
        for mode in ('extra_field','boolean_time','wrong_slot','future_entry','boolean_entry_time','invalid_device','duplicate_intent'):
            with self.subTest(mode=mode):
                policy,journal=self.bound_policy()
                policy.reserve(**self.request(),authorize=lambda:None)
                slot=next(iter(journal.rows));row=journal.rows[slot]
                if mode=='extra_field':row['extra']='unexpected'
                if mode=='boolean_time':row['updated_at']=True
                if mode=='wrong_slot':row['request_id']='a'*64
                if mode=='future_entry':row['entries'][0]['at']=1001
                if mode=='boolean_entry_time':row['entries'][0]['at']=True
                if mode=='invalid_device':row['entries'][0]['device_ref']='invalid'
                if mode=='duplicate_intent':row['entries'].append(dict(row['entries'][0]))
                request=self.request();request['subject']['account_ref']='b'*64;request['intent_ref']='c'*64
                with self.assertRaises(CustodyDenied):policy.reserve(**request,authorize=lambda:None)
                self.assertEqual(len(journal.rows),1)
    def test_authorizer_cannot_redirect_append_method(self):
        policy,journal=self.bound_policy();calls=[]
        def replacement(make):calls.append('replacement');raise ValueError('PUBLIC_FIXTURE')
        def authorize():journal._append=replacement
        with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=authorize)
        self.assertEqual(calls,[]);self.assertEqual(len(journal.rows),0)
    def test_authorizer_cannot_redirect_readback_method(self):
        policy,journal=self.bound_policy();calls=[]
        def replacement(slot):calls.append('replacement');return None
        def authorize():journal.current=replacement
        with self.assertRaises(CustodyDenied):policy.reserve(**self.request(),authorize=authorize)
        self.assertEqual(calls,[]);self.assertEqual(len(journal.rows),0)

if __name__=='__main__':unittest.main()
