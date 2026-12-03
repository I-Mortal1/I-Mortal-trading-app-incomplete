import unittest
import threading
from types import SimpleNamespace
from imortal_custody.common import CustodyDenied
from imortal_custody.custody_policy import AccountAuthorityPolicy


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.record=dict(account_ref='a'*64,role='owner',key_fingerprint='b'*64,custody='registered-device-only',policy_digest='c'*64,hardware_profile='fixture-hardware',revision=1,expires_at=1030)
        self.registry=SimpleNamespace(resolve=lambda *_:dict(self.record),is_current=lambda *_:True,
            accounts_for_key=lambda _:['a'*64],is_system_identity=lambda _:False,resolve_owner_for_device=lambda _:None)
        self.policy=AccountAuthorityPolicy(registry=self.registry,clock=lambda:1000,policy_digest='c'*64,hardware_profiles=frozenset({'fixture-hardware'}))
    def verify(self,account='a'*64,role='owner'):
        return self.policy.verify_key(account_ref=account,role=role,fingerprint='b'*64)
    def test_device_owner_and_separate_scoped_agent(self):
        self.assertTrue(self.verify())
        self.record.update(role='agent',custody='scoped-tee-hsm')
        self.assertTrue(self.verify(role='agent'))
    def test_server_owner_and_wrong_tenant_deny(self):
        self.record['custody']='scoped-tee-hsm'
        with self.assertRaises(CustodyDenied):self.verify()
        self.setUp()
        with self.assertRaises(CustodyDenied):self.verify(account='d'*64)
    def test_cross_tenant_system_and_revoked_identity_deny(self):
        self.registry.accounts_for_key=lambda _:['a'*64,'d'*64]
        with self.assertRaises(CustodyDenied):self.verify()
        self.setUp();self.registry.is_system_identity=lambda _:True
        with self.assertRaises(CustodyDenied):self.verify()
        self.setUp();self.registry.is_current=lambda *_:False
        with self.assertRaises(CustodyDenied):self.verify()
    def test_unknown_hardware_expiry_and_system_role_deny(self):
        for change in ({'hardware_profile':'software'},{'expires_at':1000}):
            self.setUp();self.record.update(change)
            with self.assertRaises(CustodyDenied):self.verify()
        with self.assertRaises(CustodyDenied):self.verify(role='root')

    def poison(self):
        touched=[]
        class Active:
            def __deepcopy__(self,memo):touched.append('copy');return {}
            def __hash__(self):touched.append('hash');return 1
            def __eq__(self,other):touched.append('eq');return True
            def __ne__(self,other):touched.append('ne');return False
        return Active(),touched

    def test_active_role_rejected_before_hashing(self):
        value,touched=self.poison()
        with self.assertRaises(CustodyDenied):self.verify(role=value)
        self.assertEqual(touched,[])

    def test_active_enrollment_reply_rejected_before_copy(self):
        value,touched=self.poison();self.registry.resolve=lambda *_:value
        with self.assertRaises(CustodyDenied):self.verify()
        self.assertEqual(touched,[])

    def test_active_account_list_rejected_before_comparison(self):
        value,touched=self.poison();self.registry.accounts_for_key=lambda _:value
        with self.assertRaises(CustodyDenied):self.verify()
        self.assertEqual(touched,[])

    def test_active_context_rejected_before_copy(self):
        value,touched=self.poison()
        with self.assertRaises(CustodyDenied):self.policy.verify_context(value,'d'*64)
        self.assertEqual(touched,[])

    def test_active_owner_reply_rejected_before_copy(self):
        value,touched=self.poison();self.registry.resolve_owner_for_device=lambda _:value
        context={k:v*64 for k,v in zip(('account_ref','device_ref','session_ref','grant_ref'),'aef1')}
        with self.assertRaises(CustodyDenied):self.policy.verify_context(context,'d'*64)
        self.assertEqual(touched,[])

    def test_active_hardware_profile_rejected_before_membership_hash(self):
        value,touched=self.poison();self.record['hardware_profile']=value
        with self.assertRaises(CustodyDenied):self.verify()
        self.assertEqual(touched,[])

    def public_context_registry(self):
        context={k:v*64 for k,v in zip(('account_ref','device_ref','session_ref','grant_ref'),'aef1')}
        self.registry.resolve_owner_for_device=lambda _:dict(account_ref=context['account_ref'],device_ref=context['device_ref'],owner_fingerprint='b'*64)
        def resolve(account,role,fingerprint):
            return {**self.record,'account_ref':account,'role':role,'key_fingerprint':fingerprint,
                    'custody':'scoped-tee-hsm' if role=='gateway' else 'registered-device-only'}
        self.registry.resolve=resolve;return context

    def test_valid_public_owner_and_separate_gateway_metadata_remain_usable(self):
        self.assertTrue(self.policy.verify_context(self.public_context_registry(),'d'*64))

    def test_owner_fingerprint_cannot_be_gateway_identity(self):
        with self.assertRaises(CustodyDenied):self.policy.verify_context(self.public_context_registry(),'b'*64)

    def test_configuration_assignment_and_method_injection_deny(self):
        for name in (*AccountAuthorityPolicy.__slots__,'verify_key','verify_context','unexpected'):
            with self.subTest(name=name),self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_ACCOUNT_AUTHORITY_CONFIGURATION'):
                setattr(self.policy,name,None)
        self.assertTrue(self.verify())

    def test_configuration_deletion_denies(self):
        for name in AccountAuthorityPolicy.__slots__:
            with self.subTest(name=name),self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_ACCOUNT_AUTHORITY_CONFIGURATION'):
                delattr(self.policy,name)
        self.assertTrue(self.verify())

    def test_constructor_reentry_denies(self):
        with self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_ACCOUNT_AUTHORITY_CONFIGURATION'):
            self.policy.__init__(registry=self.registry,clock=lambda:1000,policy_digest='c'*64,hardware_profiles=frozenset({'fixture-hardware'}))
        self.assertFalse(hasattr(self.policy,'__dict__'));self.assertTrue(self.verify())

    def test_external_clock_callback_is_outside_state_lock(self):
        checks=[]
        def clock():
            acquired=self.policy._time_lock.acquire(False);checks.append(acquired)
            if acquired:self.policy._time_lock.release()
            return 1000
        object.__setattr__(self.policy,'clock',clock)  # test-only clock injection
        self.assertTrue(self.verify());self.assertGreaterEqual(len(checks),2);self.assertTrue(all(checks))

    def test_rejected_clock_values_do_not_poison_state_lock(self):
        values=iter([1001,1000,True,1002]);object.__setattr__(self.policy,'clock',lambda:next(values))
        self.assertEqual(self.policy._now(),1001)
        for _ in range(2):
            with self.assertRaises(ValueError):self.policy._now()
        self.assertEqual(self.policy._now(),1002)

    def test_expiry_during_currentness_check_still_denies(self):
        now=[1000];object.__setattr__(self.policy,'clock',lambda:now[0])
        def current(*_):now[0]=1030;return True
        self.registry.is_current=current
        with self.assertRaises(CustodyDenied):self.verify()

    def test_concurrent_time_state_cannot_regress(self):
        checked=threading.Event();release=threading.Event();newer_clock=threading.Event();done=threading.Event();results=[]
        class PausedPolicy(AccountAuthorityPolicy):
            def __getattribute__(self,name):
                value=super().__getattribute__(name)
                if name=='last' and threading.current_thread().name=='I_Mortal-older':
                    checked.set()
                    if not release.wait(5):raise ValueError()
                return value
        def clock():
            if threading.current_thread().name=='I_Mortal-older':return 1000
            newer_clock.set();return 1001
        policy=PausedPolicy(registry=self.registry,clock=clock,policy_digest='c'*64,hardware_profiles=frozenset({'fixture-hardware'}))
        def worker(newer):
            try:results.append(policy._now())
            except Exception as exc:results.append(type(exc).__name__)
            finally:
                if newer:done.set()
        older=threading.Thread(target=worker,args=(False,),name='I_Mortal-older')
        newer=threading.Thread(target=worker,args=(True,),name='I_Mortal-newer');older.start()
        try:
            self.assertTrue(checked.wait(2));newer.start();self.assertTrue(newer_clock.wait(2))
            self.assertFalse(done.wait(.1))
        finally:
            release.set();older.join(2)
            if newer.ident is not None:newer.join(2)
        self.assertFalse(older.is_alive());self.assertFalse(newer.is_alive())
        self.assertEqual(sorted(results),[1000,1001]);self.assertEqual(policy.last,1001)
