"""I_Mortal inert recovery quota binding checks; no database, keys or mail."""
import unittest
from recovery_email_proof import ProtectedRecoveryEmailQuota
from imortal_custody.common import CustodyDenied,digest

class Journal:
    def __init__(self):
        self.rows={};self.calls=[];self.db=object();self.anchor=object();self.path=object();self.stream='f'*64
    def _append(self,make):
        self.calls.append('append');row=make(self.rows)
        self.rows[row['request_id']]=row;return row
    def current(self,slot):self.calls.append('current');return self.rows.get(slot)

class Tests(unittest.TestCase):
    def quota(self,clock=None):
        q=object.__new__(ProtectedRecoveryEmailQuota)
        q.journal=Journal();q.clock=clock or (lambda:1000)
        q.account_limit=2;q.global_limit=10;q.policy='1'*64;q._reserved=('2'*64,)
        q._pins=(q.journal,q.clock,q.account_limit,q.global_limit,q.policy,q._reserved)
        q._journal_pins=(q.journal.db,q.journal.anchor,q.journal.path,q.journal.stream)
        return q
    def reserve(self,q,authorize=lambda:None,**changes):
        request=dict(account_ref='3'*64,registration_ref='4'*64,challenge_ref='5'*64,authorize=authorize)
        request.update(changes);return q.reserve(**request)
    def test_valid_reservation_and_replay_denial(self):
        q=self.quota();self.assertIsNone(self.reserve(q));self.assertEqual(len(q.journal.rows),1)
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),1)
    def test_replacement_equality_hook_never_runs(self):
        for field in ('clock','journal'):
            with self.subTest(field=field):
                q=self.quota();calls=[]
                class Replacement:
                    def __eq__(self,other):calls.append('equality');return True
                    def __call__(self):calls.append('clock');return 1000
                setattr(q,field,Replacement())
                with self.assertRaises(CustodyDenied):self.reserve(q)
                self.assertEqual(calls,[])
    def test_authorizer_cannot_replace_journal_before_append(self):
        q=self.quota();original=q.journal;other=Journal()
        def authorize():q.journal=other
        with self.assertRaises(CustodyDenied):self.reserve(q,authorize)
        self.assertEqual(original.calls,[]);self.assertEqual(other.calls,[])
    def test_clock_cannot_replace_journal_before_append(self):
        other=Journal();holder=[]
        def clock():holder[0].journal=other;return 1000
        q=self.quota(clock);holder.append(q);original=q.journal
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(original.calls,[]);self.assertEqual(other.calls,[])
    def row(self):
        return dict(request_id='6'*64,state='recovery-email-delivery-reserved',
                    policy_digest='1'*64,account_slot='7'*64,reserved_at=900)
    def test_active_row_value_never_executes_equality(self):
        q=self.quota();calls=[]
        class ActiveText(str):
            def __eq__(self,other):calls.append('equality');return True
        row=self.row();row['state']=ActiveText(row['state']);q.journal.rows['6'*64]=row
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(calls,[]);self.assertEqual(len(q.journal.rows),1)
    def test_custom_projection_never_executes_container_hooks(self):
        q=self.quota();calls=[]
        class ActiveRows(dict):
            def __contains__(self,key):calls.append('contains');return False
            def values(self):calls.append('values');return []
        q.journal.rows=ActiveRows()
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(calls,[])
    def test_row_identifier_must_match_projection_slot(self):
        q=self.quota();q.journal.rows['8'*64]=self.row()
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),1)
    def test_valid_unrelated_history_preserves_delivery(self):
        q=self.quota();q.journal.rows['6'*64]=self.row()
        self.assertIsNone(self.reserve(q));self.assertEqual(len(q.journal.rows),2)
    def test_revocation_before_append_spends_nothing(self):
        q=self.quota()
        def revoked():raise ValueError('PUBLIC_FIXTURE_REVOCATION')
        with self.assertRaises(CustodyDenied):self.reserve(q,revoked)
        self.assertEqual(q.journal.calls,[]);self.assertEqual(q.journal.rows,{})
    def test_revocation_inside_append_spends_nothing(self):
        q=self.quota();calls=[]
        def authorize():
            calls.append(1)
            if len(calls)==2:raise ValueError('PUBLIC_FIXTURE_REVOCATION')
        with self.assertRaises(CustodyDenied):self.reserve(q,authorize)
        self.assertEqual(q.journal.rows,{})
    def test_post_commit_revocation_preserves_spent_reservation(self):
        q=self.quota();calls=[]
        def authorize():
            calls.append(1)
            if len(calls)==4:raise ValueError('PUBLIC_FIXTURE_REVOCATION')
        with self.assertRaises(CustodyDenied):self.reserve(q,authorize)
        self.assertEqual(len(q.journal.rows),1)
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),1)
    def test_lost_readback_preserves_spent_reservation(self):
        q=self.quota()
        def unavailable(slot):raise ValueError('PUBLIC_FIXTURE_LOST_READBACK')
        q.journal.current=unavailable
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),1)
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),1)
    def test_backward_clock_before_commit_denies_reservation(self):
        times=iter((1000,999));q=self.quota(lambda:next(times))
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(q.journal.rows,{})
    def test_minimum_interval_denies_then_allows_at_boundary(self):
        now=[1000];q=self.quota(lambda:now[0]);row=self.row()
        row['account_slot']=digest({'protocol':'imortal-recovery-email-quota-account-v1','account_ref':'3'*64})
        row['reserved_at']=941;q.journal.rows[row['request_id']]=row
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),1)
        now[0]=1001
        self.assertIsNone(self.reserve(q));self.assertEqual(len(q.journal.rows),2)
    def test_missing_commit_and_readback_cannot_acknowledge_reservation(self):
        q=self.quota();q.journal._append=lambda make:None
        q.journal.current=lambda slot:None
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(q.journal.rows,{})
    def test_readback_equality_hook_cannot_claim_commit(self):
        q=self.quota();calls=[]
        class FakeReadback:
            def __eq__(self,other):calls.append('equality');return True
            def __ne__(self,other):calls.append('equality');return False
        q.journal.current=lambda slot:FakeReadback()
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(calls,[]);self.assertEqual(len(q.journal.rows),1)
    def test_rewritten_commit_and_matching_readback_are_denied(self):
        q=self.quota()
        def append(make):
            row=make(q.journal.rows);row['reserved_at']=0
            q.journal.rows[row['request_id']]=row;return row
        q.journal._append=append
        with self.assertRaises(CustodyDenied):self.reserve(q)
    def test_invalid_authorization_results_never_reach_storage(self):
        for value in (True,False,'approved',{},[],object()):
            with self.subTest(kind=type(value).__name__):
                q=self.quota()
                with self.assertRaises(CustodyDenied):self.reserve(q,lambda:value)
                self.assertEqual(q.journal.calls,[])
    def test_malformed_references_never_reach_authorization_or_storage(self):
        class ActiveText(str):
            def __hash__(self):raise AssertionError('NO_HASH_HOOK')
            def __eq__(self,other):raise AssertionError('NO_EQUALITY_HOOK')
        for field in ('account_ref','registration_ref','challenge_ref'):
            for value in ('bad',True,None,ActiveText('3'*64)):
                q=self.quota();calls=[]
                with self.assertRaises(CustodyDenied):self.reserve(q,lambda:calls.append(1),**{field:value})
                self.assertEqual(calls,[]);self.assertEqual(q.journal.calls,[])
    def test_registration_change_does_not_reset_account_interval(self):
        q=self.quota();self.reserve(q)
        with self.assertRaises(CustodyDenied):self.reserve(q,registration_ref='8'*64,challenge_ref='9'*64)
        self.assertEqual(len(q.journal.rows),1)
    def test_distinct_account_can_reserve_without_sharing_account_interval(self):
        q=self.quota();self.reserve(q)
        self.assertIsNone(self.reserve(q,account_ref='8'*64,registration_ref='9'*64,challenge_ref='a'*64))
        self.assertEqual(len(q.journal.rows),2)
        self.assertEqual(len({r['account_slot'] for r in q.journal.rows.values()}),2)
    def test_challenge_replay_across_accounts_is_denied(self):
        q=self.quota();self.reserve(q)
        with self.assertRaises(CustodyDenied):self.reserve(q,account_ref='8'*64,registration_ref='9'*64)
        self.assertEqual(len(q.journal.rows),1)
    def test_hourly_limit_denies_and_expires_at_exact_boundary(self):
        now=[1000];q=self.quota(lambda:now[0])
        account=digest({'protocol':'imortal-recovery-email-quota-account-v1','account_ref':'3'*64})
        for index,at in enumerate((800,900)):
            row=self.row();row.update(request_id=format(index+16,'064x'),account_slot=account,reserved_at=at)
            q.journal.rows[row['request_id']]=row
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),2)
        now[0]=4500
        self.assertIsNone(self.reserve(q));self.assertEqual(len(q.journal.rows),3)
    def test_global_daily_limit_applies_across_accounts_and_expires(self):
        now=[1000];q=self.quota(lambda:now[0])
        for index in range(10):
            row=self.row();row.update(request_id=format(index+16,'064x'),account_slot=format(index+32,'064x'),reserved_at=100)
            q.journal.rows[row['request_id']]=row
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),10)
        now[0]=86500
        self.assertIsNone(self.reserve(q));self.assertEqual(len(q.journal.rows),11)
    def test_future_history_time_is_denied_without_new_reservation(self):
        q=self.quota();row=self.row();row['reserved_at']=1001;q.journal.rows[row['request_id']]=row
        with self.assertRaises(CustodyDenied):self.reserve(q)
        self.assertEqual(len(q.journal.rows),1)
    def test_journal_internal_rebinding_denied_before_storage(self):
        for field in ('db','anchor','path','stream'):
            with self.subTest(field=field):
                q=self.quota();setattr(q.journal,field,'e'*64 if field=='stream' else object())
                with self.assertRaises(CustodyDenied):self.reserve(q)
                self.assertEqual(q.journal.calls,[])
    def test_authorizer_cannot_change_journal_stream(self):
        q=self.quota()
        def authorize():q.journal.stream='e'*64
        with self.assertRaises(CustodyDenied):self.reserve(q,authorize)
        self.assertEqual(q.journal.calls,[])

class ConstructionTests(unittest.TestCase):
    def journal(self):
        from imortal_custody.journal import AuthorizationJournal
        journal=object.__new__(AuthorizationJournal)
        journal.db=object();journal.stream='f'*64;journal.anchor=object();journal.path=object()
        return journal
    def construct(self,journal,streams):
        return ProtectedRecoveryEmailQuota(journal=journal,reserved_streams=streams,
            clock=lambda:1000,account_hourly_limit=2,global_daily_limit=10)
    def test_valid_public_configuration_preserves_pins(self):
        journal=self.journal();streams=tuple(format(i,'064x')for i in range(1,5))
        quota=self.construct(journal,streams)
        self.assertIs(quota.journal,journal);self.assertIs(quota._reserved,streams)
    def test_active_reserved_stream_never_runs_hash_hook(self):
        calls=[]
        class ActiveText(str):
            def __hash__(self):calls.append('hash');return 1
        streams=(ActiveText('1'*64),'2'*64,'3'*64,'4'*64)
        with self.assertRaises(CustodyDenied):self.construct(self.journal(),streams)
        self.assertEqual(calls,[])
    def test_active_journal_stream_never_runs_comparison_hook(self):
        calls=[]
        class ActiveText(str):
            def __eq__(self,other):calls.append('equality');return False
        journal=self.journal();journal.stream=ActiveText('f'*64)
        with self.assertRaises(CustodyDenied):self.construct(journal,('1'*64,'2'*64,'3'*64,'4'*64))
        self.assertEqual(calls,[])

if __name__=='__main__':unittest.main()
