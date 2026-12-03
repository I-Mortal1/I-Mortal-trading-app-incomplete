"""I_Mortal key-free public inspection reply boundary checks."""
import unittest
from unittest.mock import patch
import test_model_inspection_port as fixture
from imortal_custody.common import CustodyDenied


class PublicReplyTests(unittest.TestCase):
    def setUp(self):
        self.case=fixture.PortTests();self.case.setUp();self.touched=[]
        touched=self.touched
        class Active:
            def __deepcopy__(self,memo):touched.append('copy');return {}
            def __eq__(self,other):touched.append('equality');return True
            def __ne__(self,other):touched.append('inequality');return False
        self.active=Active()

    def denied(self,authorize=None):
        with self.assertRaisesRegex(CustodyDenied,'^PROTECTED_CONTENT_INSPECTION_REQUIRED$'):
            self.case.run_port(authorize)
        self.assertEqual(self.touched,[])

    def test_initial_authorization_object_has_no_copy_or_equality_hook(self):
        self.denied(lambda:self.active)
        self.assertEqual(self.case.seen,set())

    def test_nested_authorization_object_is_not_compared(self):
        self.denied(lambda:{**self.case.subject,'sessionId':self.active})
        self.assertEqual(self.case.seen,set())

    def test_scope_object_has_no_copy_hook(self):
        self.case.port.registry.resolve_scope=lambda *_:self.active
        self.denied();self.assertEqual(self.case.seen,set())

    def test_revalidation_authorization_object_is_not_compared(self):
        calls=[]
        def authorize():
            calls.append(True)
            return dict(self.case.subject) if len(calls)==1 else self.active
        self.denied(authorize);self.assertEqual(self.case.seen,set())

    def test_registry_argument_mutation_does_not_change_subject(self):
        def consume(subject,*_):
            subject['sessionId']='foreign'
            return True
        self.case.port.registry.consume=consume
        self.assertTrue(self.case.run_port()['accepted'])
        self.assertEqual(self.case.subject['sessionId'],'fixture-session')

    def test_cyclic_scope_denies_without_consuming_nonce(self):
        scope={};scope['self']=scope
        self.case.port.registry.resolve_scope=lambda *_:scope
        self.denied();self.assertEqual(self.case.seen,set())

    def test_finite_public_market_data_remains_usable(self):
        self.case.packet['value']['price']=1234.5
        self.assertTrue(self.case.run_port()['accepted'])

    def test_slow_initial_authorization_denies_before_scope_resolution(self):
        now=[1000];calls=[];object.__setattr__(self.case.port,'clock',lambda:now[0])
        self.case.port.registry.resolve_scope=lambda *_:calls.append('scope')
        def authorize():now[0]=1020;return dict(self.case.subject)
        self.denied(authorize)
        self.assertEqual(calls,[]);self.assertEqual(self.case.seen,set())

    def test_slow_scope_resolution_denies_before_nonce_consumption(self):
        now=[1000];object.__setattr__(self.case.port,'clock',lambda:now[0])
        def resolve(*_):now[0]=1020;return dict(self.case.scope)
        self.case.port.registry.resolve_scope=resolve
        self.denied();self.assertEqual(self.case.seen,set())

    def test_slow_nonce_consumption_does_not_start_detector_or_refund_nonce(self):
        now=[1000];calls=[];object.__setattr__(self.case.port,'clock',lambda:now[0])
        consume=self.case.port.registry.consume
        def slow(*args):
            result=consume(*args);now[0]=1020;return result
        self.case.port.registry.consume=slow
        self.case.port.inspector.detector.scan=lambda _:calls.append('detector') or 'pass'
        self.denied();self.assertEqual(calls,[])
        self.assertEqual(self.case.seen,{'e'*64})

    def test_success_does_not_extend_original_acceptance_deadline(self):
        now=[1000];object.__setattr__(self.case.port,'clock',lambda:now[0])
        def resolve(*_):now[0]=1005;return dict(self.case.scope)
        self.case.port.registry.resolve_scope=resolve
        self.assertEqual(self.case.run_port()['expiresAt'],1020000)

    def test_monotonic_deadline_denies_when_wall_clock_is_frozen(self):
        elapsed=[0];consume=self.case.port.registry.consume
        def slow(*args):
            result=consume(*args);elapsed[0]=20_000_000_000;return result
        self.case.port.registry.consume=slow
        with patch('imortal_custody.model_inspection_port.time.monotonic_ns',side_effect=lambda:elapsed[0]):
            self.denied()
        self.assertEqual(self.case.seen,{'e'*64})

    def test_monotonic_rollback_denies_before_authorization(self):
        calls=[]
        with patch('imortal_custody.model_inspection_port.time.monotonic_ns',side_effect=[10,9]):
            self.denied(lambda:calls.append('authorize') or dict(self.case.subject))
        self.assertEqual(calls,[])

    def test_wall_clock_rollback_during_scope_resolution_denies(self):
        now=[1000];object.__setattr__(self.case.port,'clock',lambda:now[0])
        def resolve(*_):now[0]=999;return dict(self.case.scope)
        self.case.port.registry.resolve_scope=resolve
        self.denied();self.assertEqual(self.case.seen,set())

    def test_result_does_not_outlive_short_provenance_lease(self):
        self.case.port.inspector.resolve=lambda expected:{**expected,'observed_at':1000,'expires_at':1001}
        self.assertEqual(self.case.run_port()['expiresAt'],1001000)

    def test_provenance_expiry_reached_after_revalidation_denies(self):
        now=[1000];object.__setattr__(self.case.port,'clock',lambda:now[0])
        self.case.port.inspector.resolve=lambda expected:{**expected,'observed_at':1000,'expires_at':1001}
        original=self.case.port.inspector.revalidate_deadline
        def delayed(*args,**kwargs):
            result=original(*args,**kwargs);now[0]=1001;return result
        self.case.port.inspector.revalidate_deadline=delayed
        self.denied();self.assertEqual(self.case.seen,{'e'*64})

    def test_active_deadline_reply_never_runs_comparison_hook(self):
        touched=self.touched
        class Deadline:
            def __lt__(self,other):touched.append('lt');return False
            def __ge__(self,other):touched.append('ge');return False
        self.case.port.inspector.revalidate_deadline=lambda *_,**__:Deadline()
        self.denied()

    def test_deadline_reply_requires_exact_integer(self):
        for deadline in (True,1001.0,-1,None):
            self.setUp()
            self.case.port.inspector.revalidate_deadline=lambda *_,**__:deadline
            with self.subTest(deadline=deadline):self.denied()

    def test_deadline_helper_rejects_foreign_or_mismatched_lease(self):
        inspector=self.case.port.inspector
        lease=inspector.inspect(kind='tool',scope=self.case.scope,value={'symbol':'ETH'},authorize=lambda:True)
        with self.assertRaises(CustodyDenied):
            inspector.revalidate_deadline(lease,kind='tool',scope=self.case.scope,value={'symbol':'OTHER'},authorize=lambda:True)
        with self.assertRaises(CustodyDenied):
            inspector.revalidate_deadline(object(),kind='tool',scope=self.case.scope,value={'symbol':'ETH'},authorize=lambda:True)

    def test_deadline_helper_still_requires_current_authority(self):
        inspector=self.case.port.inspector
        lease=inspector.inspect(kind='tool',scope=self.case.scope,value={'symbol':'ETH'},authorize=lambda:True)
        self.assertEqual(inspector.revalidate_deadline(lease,kind='tool',scope=self.case.scope,value={'symbol':'ETH'},authorize=lambda:True),1030)
        inspector.current=lambda *_:False
        with self.assertRaises(CustodyDenied):
            inspector.revalidate_deadline(lease,kind='tool',scope=self.case.scope,value={'symbol':'ETH'},authorize=lambda:True)


if __name__=='__main__':unittest.main()
