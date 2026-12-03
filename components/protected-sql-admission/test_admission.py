import importlib.util
from pathlib import Path
import sys
import threading
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace
import unittest

if 'admission' not in sys.modules:
    spec = importlib.util.spec_from_file_location('admission', Path(__file__).with_name('admission.py'))
    module = importlib.util.module_from_spec(spec)
    sys.modules['admission'] = module
    spec.loader.exec_module(module)
from admission import SqlConnectionAdmission, AdmissionDenied, Limits


class Connection:
    def __init__(self):
        self.closed = False
        self.autocommit = True
        self.info = SimpleNamespace(transaction_status=0)
        self.calls = []
        self.commits = self.rollbacks = self.closes = 0
        self.fail_execute = self.fail_commit = self.fail_fetch = self.fail_close = False

    def execute(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.fail_execute:
            raise RuntimeError('PRIVATE_PROVIDER_SENTINEL')
        def fetch():
            if self.fail_fetch:
                raise RuntimeError('PRIVATE_PROVIDER_SENTINEL')
            return (1,)
        return SimpleNamespace(fetchone=fetch)

    @contextmanager
    def transaction(self):
        self.info.transaction_status = 2
        try:
            yield
        except BaseException:
            self.rollbacks += 1
            raise
        else:
            self.commits += 1
            if self.fail_commit:
                raise RuntimeError('PRIVATE_COMMIT_SENTINEL')
        finally:
            self.info.transaction_status = 0

    def close(self):
        self.closes += 1
        if self.fail_close:
            raise RuntimeError('PRIVATE_CLOSE_SENTINEL')
        self.closed = True


class Tests(unittest.TestCase):
    def setUp(self):
        self.db = Connection()
        self.now = 100
        self.allowed = True
        self.connections = 0
        self.accepted = []
        self.limits = Limits(1, 1, .01, 5, 1000, 500, 1000)
        def authorize():
            if not self.allowed:
                raise RuntimeError('PRIVATE_POLICY_SENTINEL')
        def connect():
            self.connections += 1
            return self.db
        def accept(db):
            self.assertEqual(len(db.calls), 3)
            self.accepted.append(db)
        self.kwargs = dict(connect=connect, verify_transport=lambda db:None, accept_connection=accept,
                           authorize=authorize, limits=self.limits, clock=lambda:self.now)
        self.factory = SqlConnectionAdmission(**self.kwargs)

    def test_acceptance_precedes_fixed_role_and_limits(self):
        with self.factory.lease() as db:
            self.assertEqual(self.accepted, [self.db])
            self.assertEqual(self.db.calls[3][0], ('SET ROLE imortal_auth_runtime',))
            self.assertEqual(len(self.db.calls), 4)
            self.assertEqual(db.info.transaction_status, 0)
            with db.transaction():
                self.assertEqual(db.execute('synthetic query').fetchone(), (1,))
        self.assertTrue(self.db.closed)
        self.assertEqual(self.db.commits, 1)

    def test_released_connection_and_cursor_denied(self):
        with self.factory.lease() as db:
            cursor = db.execute('synthetic')
        for call in (lambda:db.execute('forbidden'), cursor.fetchone, lambda:db.info):
            with self.assertRaises(AdmissionDenied): call()

    def test_cross_thread_denied(self):
        errors = []
        with self.factory.lease() as db:
            def work():
                try: db.execute('forbidden')
                except AdmissionDenied: errors.append(True)
            thread=threading.Thread(target=work); thread.start(); thread.join(timeout=1)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [True])

    def test_expiry_denies_and_rolls_back(self):
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease() as db:
                with db.transaction(): self.now += 5
        self.assertEqual((self.db.commits,self.db.rollbacks), (0,1))

    def test_slow_authorization_cannot_execute_after_lease_expiry(self):
        delay=[False]
        def authorize():
            if delay[0]:self.now+=5
        factory=SqlConnectionAdmission(**{**self.kwargs,'authorize':authorize})
        with self.assertRaises(AdmissionDenied):
            with factory.lease() as db:
                before=len(self.db.calls);delay[0]=True
                try:db.execute('must never execute')
                finally:self.assertEqual(len(self.db.calls),before)

    def test_slow_authorization_cannot_commit_after_lease_expiry(self):
        delay=[False]
        def authorize():
            if delay[0]:self.now+=5
        factory=SqlConnectionAdmission(**{**self.kwargs,'authorize':authorize})
        with self.assertRaises(AdmissionDenied):
            with factory.lease() as db:
                with db.transaction():delay[0]=True
        self.assertEqual((self.db.commits,self.db.rollbacks),(0,1))

    def test_close_during_authorization_denies_before_sql(self):
        closing=[False]
        def authorize():
            if closing[0]:factory.close()
        factory=SqlConnectionAdmission(**{**self.kwargs,'authorize':authorize})
        with self.assertRaises(AdmissionDenied):
            with factory.lease() as db:
                before=len(self.db.calls);closing[0]=True
                try:db.execute('must never execute')
                finally:self.assertEqual(len(self.db.calls),before)

    def test_revoked_during_transaction_rolls_back(self):
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease() as db:
                with db.transaction(): self.allowed = False
        self.assertEqual((self.db.commits,self.db.rollbacks), (0,1))

    def test_capacity_bounded_without_another_connect(self):
        with self.factory.lease():
            with self.assertRaisesRegex(AdmissionDenied,'CAPACITY'):
                with self.factory.lease(): pass
        self.assertEqual(self.connections,1)

    def test_duplicate_connection_not_closed_under_owner(self):
        self.factory=SqlConnectionAdmission(**{**self.kwargs,'limits':replace(self.limits,maximum_connections=2)})
        with self.factory.lease():
            with self.assertRaisesRegex(AdmissionDenied,'ALREADY_LEASED'):
                with self.factory.lease(): pass
            self.assertFalse(self.db.closed)
        self.assertEqual(self.db.closes,1)

    def test_ambient_transaction_rejected_before_acceptance(self):
        self.db.info.transaction_status=2
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease(): pass
        self.assertEqual(self.accepted,[])
        self.assertEqual(self.db.calls,[])
        self.assertTrue(self.db.closed)

    def test_non_autocommit_rejected(self):
        self.db.autocommit=False
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease(): pass
        self.assertTrue(self.db.closed)

    def test_acceptance_cannot_leave_transaction_active(self):
        def accept(db): db.info.transaction_status=2
        f=SqlConnectionAdmission(**{**self.kwargs,'accept_connection':accept})
        with self.assertRaises(AdmissionDenied):
            with f.lease(): pass
        self.assertEqual(len(self.db.calls),3)

    def test_boolean_acceptance_is_not_authorization(self):
        f=SqlConnectionAdmission(**{**self.kwargs,'accept_connection':lambda db:True})
        with self.assertRaises(AdmissionDenied):
            with f.lease(): pass
        self.assertTrue(self.db.closed)

    def test_boolean_authorization_denied_before_connect(self):
        f=SqlConnectionAdmission(**{**self.kwargs,'authorize':lambda:True})
        with self.assertRaises(AdmissionDenied):
            with f.lease(): pass
        self.assertEqual(self.connections,0)

    def test_connect_error_sanitized_and_capacity_released(self):
        def connect(): raise RuntimeError('PRIVATE_CONNECT_SENTINEL')
        f=SqlConnectionAdmission(**{**self.kwargs,'connect':connect})
        for _ in range(2):
            with self.assertRaisesRegex(AdmissionDenied,'^SQL_ADMISSION_UNAVAILABLE$'):
                with f.lease(): pass

    def test_setup_error_closes_owned_connection(self):
        self.db.fail_execute=True
        with self.assertRaisesRegex(AdmissionDenied,'^SQL_ADMISSION_UNAVAILABLE$'):
            with self.factory.lease(): pass
        self.assertTrue(self.db.closed)

    def test_execute_error_not_retried(self):
        with self.assertRaisesRegex(AdmissionDenied,'UNCERTAIN_DO_NOT_RETRY'):
            with self.factory.lease() as db:
                self.db.fail_execute=True
                db.execute('synthetic failed operation')
        self.assertEqual(len(self.db.calls),5)
        self.assertEqual(self.connections,1)

    def test_fetch_error_sanitized(self):
        with self.assertRaisesRegex(AdmissionDenied,'UNCERTAIN_DO_NOT_RETRY'):
            with self.factory.lease() as db:
                cursor=db.execute('synthetic');self.db.fail_fetch=True;cursor.fetchone()

    def test_commit_reply_loss_not_retried(self):
        with self.assertRaisesRegex(AdmissionDenied,'UNCERTAIN_DO_NOT_RETRY'):
            with self.factory.lease() as db:
                self.db.fail_commit=True
                with db.transaction(): db.execute('synthetic mutation')
        self.assertEqual(self.db.commits,1)
        self.assertEqual(self.connections,1)

    def test_close_error_disables_future_admission(self):
        self.db.fail_close=True
        with self.assertRaisesRegex(AdmissionDenied,'CLOSE_FAILED'):
            with self.factory.lease(): pass
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease(): pass
        self.assertEqual(self.connections,1)

    def test_shutdown_revokes_existing_lease(self):
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease() as db:
                self.factory.close();db.execute('forbidden')
        self.assertTrue(self.db.closed)

    def test_normal_exit_rechecks_current_authority(self):
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease(): self.allowed=False

    def test_invalid_limits(self):
        for field,value in [('maximum_connections',True),('maximum_connections',0),('maximum_waiters',0),
                            ('wait_seconds',float('nan')),('lease_seconds',61),
                            ('statement_ms',0),('lock_ms',1001),('idle_transaction_ms',-1)]:
            with self.subTest(field=field,value=value),self.assertRaises(ValueError):
                SqlConnectionAdmission(**{**self.kwargs,'limits':replace(self.limits,**{field:value})})

    def test_transport_denial_sends_no_sql(self):
        def transport(db): raise RuntimeError('PRIVATE_TRANSPORT_SENTINEL')
        f=SqlConnectionAdmission(**{**self.kwargs,'verify_transport':transport})
        with self.assertRaisesRegex(AdmissionDenied,'^SQL_ADMISSION_UNAVAILABLE$'):
            with f.lease(): pass
        self.assertEqual(self.db.calls,[])
        self.assertTrue(self.db.closed)

    def test_transport_cannot_leave_an_ambient_transaction(self):
        def transport(db): db.info.transaction_status=2
        f=SqlConnectionAdmission(**{**self.kwargs,'verify_transport':transport})
        with self.assertRaises(AdmissionDenied):
            with f.lease(): pass
        self.assertEqual(self.db.calls,[])

    def test_concurrent_capacity_denies_other_thread(self):
        errors=[]
        with self.factory.lease():
            def work():
                try:
                    with self.factory.lease(): pass
                except AdmissionDenied: errors.append(True)
            thread=threading.Thread(target=work);thread.start();thread.join(timeout=1)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors,[True])
        self.assertEqual(self.connections,1)

    def test_existing_account_adapter_uses_lease_without_api_changes(self):
        root=Path(__file__).resolve().parents[2]
        sys.path[:0]=[str(root/'components/tee-wallet-custody'),str(root/'components/tee-wallet-custody/tests')]
        from test_auth_postgres import Codec
        from imortal_custody.auth_postgres import AuthCiphertextPostgresRepository
        from imortal_custody.private_records import RecordScope
        import uuid
        scope=RecordScope(*(str(uuid.uuid4()) for _ in range(3)),1,'profile')
        with self.factory.lease() as db:
            repo=AuthCiphertextPostgresRepository(connection=db,codec=Codec())
            result=repo.create_account(account_ref='11'*32,email_lookup_mac='22'*32,
                scope=scope,value={'private':'synthetic secret'},operation_ref='33'*32)
        self.assertEqual(result['revision'],1)
        self.assertEqual(self.db.commits,1)
        self.assertNotIn('synthetic secret',repr(self.db.calls))

    def test_clock_regression_denied(self):
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease() as db:
                self.now-=1;db.execute('forbidden')

    def test_nonfinite_clock_denied(self):
        self.now=float('nan')
        with self.assertRaises(AdmissionDenied):
            with self.factory.lease(): pass
        self.assertTrue(self.db.closed)

    def test_nested_transaction_denied(self):
        with self.factory.lease() as db:
            with db.transaction():
                with self.assertRaisesRegex(AdmissionDenied,'IDLE_SQL_TRANSACTION_REQUIRED'):
                    with db.transaction(): pass
        self.assertEqual(self.db.commits,1)

    def test_pending_transaction_cannot_publish_success(self):
        with self.assertRaisesRegex(AdmissionDenied,'UNFINISHED_TRANSACTION'):
            with self.factory.lease(): self.db.info.transaction_status=2
        self.assertTrue(self.db.closed)

    def test_waiting_queue_is_bounded(self):
        started=threading.Event();finish=threading.Event();errors=[]
        slots=self.factory._slots
        class Slots:
            def acquire(inner,**kwargs):
                started.set()
                if not finish.wait(timeout=1): raise AssertionError("test synchronization timed out")
                return False
            def release(inner): return slots.release()
        with self.factory.lease():
            self.factory._slots=Slots()
            def wait():
                try:
                    with self.factory.lease(): pass
                except AdmissionDenied: errors.append(True)
            thread=threading.Thread(target=wait);thread.start()
            self.assertTrue(started.wait(timeout=1))
            with self.assertRaisesRegex(AdmissionDenied,'QUEUE_EXHAUSTED'):
                with self.factory.lease(): pass
            finish.set()
            thread.join(timeout=1);self.assertFalse(thread.is_alive())
        self.assertEqual(errors,[True])
        self.assertEqual(self.connections,1)


if __name__=='__main__': unittest.main()
