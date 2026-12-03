import copy
import unittest
from pathlib import Path
from unittest.mock import Mock
import test_operation_boundary as fixture
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.auth_attempts import ProtectedAuthAttempts


class AttemptTests(unittest.TestCase):
    def setUp(self):
        fixture.OperationTests.setUp(self)
        self.anchor.enroll('6'*64,{'sequence':0,'head':GENESIS})
        self.store=AuthorizationJournal(Path(self.tmp.name)/'attempts',stream='6'*64,anchor=self.anchor,bootstrap=True)
        self.count=0;self.allowed=True
        self.service=self.build()
    def tearDown(self):
        self.store.close();fixture.OperationTests.tearDown(self)
    def build(self,**extra):
        args=dict(journal=self.store,namespace='password',actions=frozenset({'create','verify','replace','rehash'}),
                  window_seconds=60,account_limit=3,device_limit=2,clock=lambda:self.now)
        args.update(extra);return ProtectedAuthAttempts(**args)
    def authorize(self):
        if not self.allowed:raise CustodyDenied('REVOKED')
    def reserve(self,subject=None,action='verify',intent=None):
        self.count+=1
        return self.service.reserve(subject=subject or self.subject,action=action,
            intent_ref=intent or digest({'attempt':self.count}),now=self.now,authorize=self.authorize)
    def test_restart_preserves_limit(self):
        self.reserve();self.reserve()
        self.store.close();self.store=AuthorizationJournal(Path(self.tmp.name)/'attempts',stream='6'*64,anchor=self.anchor)
        self.service=self.build()
        with self.assertRaises(CustodyDenied):self.reserve()
    def test_actions_and_sessions_share_budget(self):
        self.reserve(action='create');self.subject['session_ref']='1'*64
        self.reserve(action='replace')
        with self.assertRaises(CustodyDenied):self.reserve(action='rehash')
    def test_new_devices_do_not_reset_account_limit(self):
        self.reserve();self.reserve();other=copy.deepcopy(self.subject);other['device_ref']='2'*64
        self.reserve(other);other['device_ref']='3'*64
        with self.assertRaises(CustodyDenied):self.reserve(other)
    def test_independent_account_and_sliding_expiry(self):
        self.reserve();self.now+=30;self.reserve()
        other=copy.deepcopy(self.subject);other['account_ref']='3'*64;self.reserve(other)
        self.now+=29
        with self.assertRaises(CustodyDenied):self.reserve()
        self.now+=1;self.assertTrue(self.reserve())
    def test_replay_and_clock_rollback(self):
        token='1'*64;self.reserve(intent=token)
        with self.assertRaises(CustodyDenied):self.reserve(intent=token)
        self.now-=1
        with self.assertRaises(CustodyDenied):self.reserve()
    def test_policy_change_cannot_reset_budget(self):
        self.reserve();self.service=self.build(account_limit=4)
        with self.assertRaises(CustodyDenied):self.reserve()
    def test_revoked_or_missing_authority_and_invalid_requests_do_not_append(self):
        self.allowed=False
        with self.assertRaises(CustodyDenied):self.reserve()
        self.assertEqual(self.store._current()[0],0)
        self.allowed=True
        with self.assertRaises(CustodyDenied):self.reserve(action='anything')
        self.assertEqual(self.store._current()[0],0)
    def test_anchor_uncertainty_blocks_later_reads(self):
        self.anchor.compare_and_swap=Mock(return_value=False)
        with self.assertRaises(CustodyDenied):self.reserve()
        with self.assertRaises(CustodyDenied):self.reserve()
    def test_time_advancing_during_authorization_is_not_a_false_failure(self):
        calls=[0]
        def advance():
            calls[0]+=1
            self.now+=1
        self.authorize=advance
        self.assertTrue(self.reserve())
        self.assertGreater(calls[0],2)
    def test_revocation_after_commit_does_not_restore_budget(self):
        cas=self.anchor.compare_and_swap
        def revoke(*args):
            result=cas(*args);self.allowed=False;return result
        self.anchor.compare_and_swap=revoke
        with self.assertRaises(CustodyDenied):self.reserve()
        self.anchor.compare_and_swap=cas;self.allowed=True
        self.reserve()
        with self.assertRaises(CustodyDenied):self.reserve()
    def test_invalid_policy_has_no_default(self):
        for args in [dict(device_limit=0),dict(account_limit=True),dict(window_seconds=0),dict(namespace='other')]:
            with self.assertRaises(CustodyDenied):self.build(**args)


class EmailCompositionTests(unittest.TestCase):
    def test_real_limiter_with_email_root_and_encrypted_commit(self):
        from test_email_verification import EmailTests
        fixture_case=EmailTests()
        fixture_case.setUp()
        store=None
        try:
            fixture_case.anchor.enroll('8'*64,{'sequence':0,'head':GENESIS})
            store=AuthorizationJournal(Path(fixture_case.tmp.name)/'email-attempts',stream='8'*64,
                                       anchor=fixture_case.anchor,bootstrap=True)
            fixture_case.service.attempts=ProtectedAuthAttempts(journal=store,namespace='email',
                actions=frozenset({'register','resend','verify'}),window_seconds=60,
                account_limit=2,device_limit=2,clock=lambda:fixture_case.now)
            fixture_case.apply('register',1)
            result=fixture_case.apply('verify',2,{'code':b'11111111'})
            self.assertFalse(result['accepted'])
            with self.assertRaises(CustodyDenied):fixture_case.apply('verify',3)
            self.assertFalse(fixture_case.apply('status',2)['email_verified'])
            self.assertEqual(store._current()[0],2)
        finally:
            if store is not None:store.close()
            fixture_case.tearDown()


class PasswordCompositionTests(unittest.TestCase):
    def test_real_limiter_denies_before_hashing_or_secret_consumption(self):
        from test_password_credentials import PasswordTests
        case=PasswordTests();case.setUp();store=None
        try:
            case.anchor.enroll('8'*64,{'sequence':0,'head':GENESIS})
            store=AuthorizationJournal(Path(case.tmp.name)/'password-attempts',stream='8'*64,
                                       anchor=case.anchor,bootstrap=True)
            case.service.attempts=ProtectedAuthAttempts(journal=store,namespace='password',
                actions=frozenset({'create','verify','replace','rehash'}),window_seconds=60,
                account_limit=2,device_limit=2,clock=lambda:case.now)
            case.apply('create',1)
            self.assertTrue(case.apply('verify',1)['matched'])
            count=case.inputs.consume.call_count
            with self.assertRaises(CustodyDenied):case.apply('verify',1)
            self.assertEqual(case.inputs.consume.call_count,count)
        finally:
            if store is not None:store.close()
            case.tearDown()
