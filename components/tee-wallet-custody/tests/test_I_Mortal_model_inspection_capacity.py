"""I_Mortal key-free nonwaiting inspection admission checks."""
import threading,unittest
from unittest.mock import Mock,patch
import test_model_inspection_port as fixture
from imortal_custody.common import CustodyDenied
from imortal_custody.model_inspection_port import ModelInspectionPort
from imortal_custody.connection_inspection import ProtectedConnectionInspector
from imortal_custody.inspection_worker import ProtectedTransactionInspector


class CapacityTests(unittest.TestCase):
    # Explicit test-only reflection sets up saturation/faults; production setters deny.
    def case(self):
        case=fixture.PortTests();case.setUp();return case

    def test_port_has_eight_nonwaiting_slots(self):
        case=self.case();held=0
        try:
            for _ in range(8):self.assertTrue(case.port._slots.acquire(False));held+=1
            self.assertFalse(case.port._slots.acquire(False))
        finally:
            for _ in range(held):case.port._slots.release()

    def test_process_pool_has_32_nonwaiting_slots(self):
        pool=ModelInspectionPort._process_slots;held=0
        try:
            for _ in range(32):self.assertTrue(pool.acquire(False));held+=1
            self.assertFalse(pool.acquire(False))
        finally:
            for _ in range(held):pool.release()

    def test_busy_port_touches_no_clock_authorization_registry_or_nonce(self):
        case=self.case();object.__setattr__(case.port,'_slots',threading.BoundedSemaphore(1))
        object.__setattr__(case.port,'clock',Mock());case.port.registry.resolve_scope=Mock();case.port.registry.consume=Mock();authorize=Mock()
        case.port._slots.acquire()
        try:
            with self.assertRaisesRegex(CustodyDenied,'^MODEL_INSPECTION_CAPACITY_UNAVAILABLE$'):case.run_port(authorize)
            case.port.clock.assert_not_called();authorize.assert_not_called()
            case.port.registry.resolve_scope.assert_not_called();case.port.registry.consume.assert_not_called()
        finally:case.port._slots.release()

    def test_process_saturation_releases_local_permit(self):
        case=self.case();object.__setattr__(case.port,'_slots',threading.BoundedSemaphore(1))
        pool=threading.BoundedSemaphore(1);pool.acquire()
        with patch.object(ModelInspectionPort,'_process_slots',pool):
            with self.assertRaisesRegex(CustodyDenied,'CAPACITY_UNAVAILABLE'):case.run_port()
            self.assertEqual(case.seen,set());pool.release()
            self.assertTrue(case.run_port()['accepted'])

    def test_blocked_authorization_retains_permits_until_return(self):
        case=self.case();object.__setattr__(case.port,'_slots',threading.BoundedSemaphore(1))
        pool=threading.BoundedSemaphore(1);started=threading.Event();release=threading.Event();results=[]
        def authorize():
            started.set()
            if not release.wait(5):raise ValueError()
            return dict(case.subject)
        def worker():
            try:results.append(case.run_port(authorize)['accepted'])
            except Exception as exc:results.append(type(exc).__name__)
        with patch.object(ModelInspectionPort,'_process_slots',pool):
            thread=threading.Thread(target=worker);thread.start()
            try:
                self.assertTrue(started.wait(2));self.assertFalse(pool.acquire(False))
                with self.assertRaisesRegex(CustodyDenied,'CAPACITY_UNAVAILABLE'):case.run_port()
                self.assertEqual(results,[])
            finally:release.set();thread.join(2)
            self.assertFalse(thread.is_alive());self.assertEqual(results,[True])
            self.assertTrue(pool.acquire(False));pool.release()

    def test_callback_exception_releases_both_permits(self):
        case=self.case();object.__setattr__(case.port,'_slots',threading.BoundedSemaphore(1));pool=threading.BoundedSemaphore(1)
        def failed():raise ValueError('PUBLIC FIXTURE FAILURE')
        with patch.object(ModelInspectionPort,'_process_slots',pool):
            with self.assertRaises(CustodyDenied):case.run_port(failed)
            self.assertTrue(case.run_port()['accepted'])

    def test_busy_port_does_not_consume_other_port_capacity(self):
        first=self.case();second=self.case();object.__setattr__(first.port,'_slots',threading.BoundedSemaphore(1));first.port._slots.acquire()
        try:
            with self.assertRaises(CustodyDenied):first.run_port()
            self.assertTrue(second.run_port()['accepted'])
        finally:first.port._slots.release()

    def test_process_pool_covers_multiple_ports(self):
        pool=threading.BoundedSemaphore(1);pool.acquire();first=self.case();second=self.case()
        with patch.object(ModelInspectionPort,'_process_slots',pool):
            try:
                for case in (first,second):
                    with self.assertRaisesRegex(CustodyDenied,'CAPACITY_UNAVAILABLE'):case.run_port()
                    self.assertEqual(case.seen,set())
            finally:pool.release()
            self.assertTrue(first.run_port()['accepted']);self.assertTrue(second.run_port()['accepted'])

    def test_configuration_assignment_and_method_injection_deny(self):
        case=self.case()
        for name in (*ModelInspectionPort.__slots__,'inspect_serialized','now','unexpected'):
            with self.subTest(name=name),self.assertRaisesRegex(CustodyDenied,'^IMMUTABLE_MODEL_INSPECTION_CONFIGURATION$'):
                setattr(case.port,name,None)
        self.assertTrue(case.run_port()['accepted'])

    def test_configuration_deletion_denies(self):
        case=self.case()
        for name in ModelInspectionPort.__slots__:
            with self.subTest(name=name),self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_MODEL_INSPECTION_CONFIGURATION'):
                delattr(case.port,name)
        self.assertTrue(case.run_port()['accepted'])

    def test_constructor_reentry_denies_without_changing_configuration(self):
        case=self.case();port=case.port
        with self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_MODEL_INSPECTION_CONFIGURATION'):
            port.__init__(inspector=port.inspector,registry=port.registry,clock=port.clock)
        self.assertTrue(case.run_port()['accepted'])

    def test_instance_has_no_dynamic_attribute_dictionary(self):
        self.assertFalse(hasattr(self.case().port,'__dict__'))

    def test_reflective_registry_replacement_during_authorization_denies(self):
        case=self.case();replacement=Mock()
        def authorize():
            object.__setattr__(case.port,'registry',replacement)
            return dict(case.subject)
        with self.assertRaisesRegex(CustodyDenied,'^PROTECTED_CONTENT_INSPECTION_REQUIRED$'):case.run_port(authorize)
        replacement.resolve_scope.assert_not_called();self.assertEqual(case.seen,set())

    def test_reflective_clock_replacement_during_resolution_denies(self):
        case=self.case();replacement=Mock()
        def resolve(*_):
            object.__setattr__(case.port,'clock',replacement)
            return dict(case.scope)
        case.port.registry.resolve_scope=resolve
        with self.assertRaises(CustodyDenied):case.run_port()
        replacement.assert_not_called();self.assertEqual(case.seen,set())

    def test_reflective_inspector_replacement_after_consumption_denies(self):
        case=self.case();replacement=Mock();consume=case.port.registry.consume
        def changed(*args):
            result=consume(*args);object.__setattr__(case.port,'inspector',replacement);return result
        case.port.registry.consume=changed
        with self.assertRaises(CustodyDenied):case.run_port()
        replacement.inspect.assert_not_called();self.assertEqual(case.seen,{'e'*64})

    def test_external_clock_callback_does_not_run_under_state_lock(self):
        case=self.case();calls=[]
        def clock():
            acquired=case.port._time_lock.acquire(False);calls.append(acquired)
            if acquired:case.port._time_lock.release()
            return 1000
        object.__setattr__(case.port,'clock',clock)
        self.assertTrue(case.run_port()['accepted']);self.assertTrue(calls);self.assertTrue(all(calls))

    def test_invalid_and_rollback_clock_errors_do_not_poison_state_lock(self):
        case=self.case();values=iter([1001,1000,True,1002])
        object.__setattr__(case.port,'clock',lambda:next(values))
        self.assertEqual(case.port.now(),1001)
        for _ in range(2):
            with self.assertRaises(ValueError):case.port.now()
        self.assertEqual(case.port.now(),1002)

    def test_concurrent_clock_updates_cannot_overwrite_newer_time(self):
        case=self.case();checked=threading.Event();release=threading.Event();newer_clock=threading.Event();done=threading.Event();results=[]
        class PausedPort(ModelInspectionPort):
            # Test-only scheduling hook at the read/check/update boundary.
            def __getattribute__(self,name):
                value=super().__getattribute__(name)
                if name=='last' and threading.current_thread().name=='I_Mortal-older':
                    checked.set()
                    if not release.wait(5):raise ValueError()
                return value
        def clock():
            if threading.current_thread().name=='I_Mortal-older':return 1000
            newer_clock.set();return 1001
        port=PausedPort(inspector=case.port.inspector,registry=case.port.registry,clock=clock)
        def worker(newer):
            try:results.append(port.now())
            except Exception as exc:results.append(type(exc).__name__)
            finally:
                if newer:done.set()
        older=threading.Thread(target=worker,args=(False,),name='I_Mortal-older')
        newer=threading.Thread(target=worker,args=(True,),name='I_Mortal-newer')
        older.start()
        try:
            self.assertTrue(checked.wait(2));newer.start();self.assertTrue(newer_clock.wait(2))
            self.assertFalse(done.wait(.1))
        finally:
            release.set();older.join(2)
            if newer.ident is not None:newer.join(2)
        self.assertFalse(older.is_alive());self.assertFalse(newer.is_alive())
        self.assertEqual(sorted(results),[1000,1001]);self.assertEqual(port.last,1001)


class AdjacentClockTests(unittest.TestCase):
    def clock_only(self,base,field,clock):
        # No reviewer/issuer composition: exercise only the public clock method.
        target=object.__new__(base);target.clock=clock
        setattr(target,field,-1);target._time_lock=threading.Lock();return target

    def race(self,base,field):
        checked=threading.Event();release=threading.Event();newer_clock=threading.Event();done=threading.Event();results=[]
        class Paused(base):
            def __getattribute__(self,name):
                value=super().__getattribute__(name)
                if name==field and threading.current_thread().name=='I_Mortal-older':
                    checked.set()
                    if not release.wait(5):raise ValueError()
                return value
        def clock():
            if threading.current_thread().name=='I_Mortal-older':return 1000
            newer_clock.set();return 1001
        target=self.clock_only(Paused,field,clock)
        def worker(newer):
            try:results.append(target.now())
            except Exception as exc:results.append(type(exc).__name__)
            finally:
                if newer:done.set()
        older=threading.Thread(target=worker,args=(False,),name='I_Mortal-older')
        newer=threading.Thread(target=worker,args=(True,),name='I_Mortal-newer')
        older.start()
        try:
            self.assertTrue(checked.wait(2));newer.start();self.assertTrue(newer_clock.wait(2))
            self.assertFalse(done.wait(.1))
        finally:
            release.set();older.join(2)
            if newer.ident is not None:newer.join(2)
        self.assertFalse(older.is_alive());self.assertFalse(newer.is_alive())
        self.assertEqual(sorted(results),[1000,1001]);self.assertEqual(getattr(target,field),1001)

    def unlocked_callback(self,base,field):
        target=self.clock_only(base,field,lambda:0);calls=[]
        def clock():
            acquired=target._time_lock.acquire(False);calls.append(acquired)
            if acquired:target._time_lock.release()
            return 1000
        target.clock=clock;self.assertEqual(target.now(),1000);self.assertEqual(calls,[True])

    def error_recovery(self,base,field,error):
        values=iter([1001,1000,True,1002]);target=self.clock_only(base,field,lambda:next(values))
        self.assertEqual(target.now(),1001)
        for _ in range(2):
            with self.assertRaises(error):target.now()
        self.assertEqual(target.now(),1002)

    def test_connection_concurrent_clock_state(self):self.race(ProtectedConnectionInspector,'_last')
    def test_transaction_concurrent_clock_state(self):self.race(ProtectedTransactionInspector,'last')
    def test_connection_clock_callback_is_outside_lock(self):self.unlocked_callback(ProtectedConnectionInspector,'_last')
    def test_transaction_clock_callback_is_outside_lock(self):self.unlocked_callback(ProtectedTransactionInspector,'last')
    def test_connection_clock_error_recovery(self):self.error_recovery(ProtectedConnectionInspector,'_last',CustodyDenied)
    def test_transaction_clock_error_recovery(self):self.error_recovery(ProtectedTransactionInspector,'last',ValueError)


if __name__=='__main__':unittest.main()
