"""I_Mortal key-free checkpoint cleanup and capacity tests; no real sockets."""
import ast,inspect,threading,unittest
from types import SimpleNamespace
from unittest.mock import patch
import imortal_custody.mtls as module

class Tests(unittest.TestCase):
    def fixtures(self,failures=None):
        failures=failures or {};calls=[]
        def action(name):
            def run(*args):
                calls.append(name)
                if name in failures:raise failures[name]('public fixture failure')
            return run
        timer=SimpleNamespace(cancel=action('timer'))
        conn=SimpleNamespace(close=action('connection'))
        sockets=[SimpleNamespace(shutdown=action('shutdown1'),close=action('socket1')),
                 SimpleNamespace(shutdown=action('shutdown2'),close=action('socket2'))]
        owner=SimpleNamespace(slots=SimpleNamespace(release=action('release')))
        return owner,conn,timer,sockets,calls
    def extracted(self,callback=False):
        tree=ast.parse(inspect.getsource(module))
        cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='MutualTlsJsonTransport')
        exchange=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='exchange')
        cancel=next(n for n in exchange.body if isinstance(n,ast.FunctionDef) and n.name=='cancel')
        final=next(n.finalbody for n in exchange.body if isinstance(n,ast.Try) and n.finalbody)
        code=ast.parse('def probe(self,conn,timer,sockets):\n    expired=threading.Event()\n    cleanup_failed=threading.Event()\n    return None\n')
        body=code.body[0].body[:-1];body.append(cancel)
        if callback:body.extend(ast.parse('cancel()\nreturn cleanup_failed.is_set()').body)
        else:body.append(ast.Try(body=[ast.Return(value=ast.Constant(value='public-marker'))],handlers=[],orelse=[],finalbody=final))
        code.body[0].body=body;ast.fix_missing_locations(code);namespace=dict(module.__dict__)
        exec(compile(code,'I_Mortal_exact_checkpoint_cleanup','exec'),namespace)
        return namespace['probe']
    def expect_safe_denial(self,fixture):
        owner,conn,timer,sockets,calls=fixture
        try:self.extracted()(owner,conn,timer,sockets)
        except Exception as error:
            self.assertIs(type(error),module.CustodyDenied)
            self.assertEqual(str(error),'CHECKPOINT_TRANSPORT_UNCERTAIN')
        else:self.fail('uncertain cleanup must withhold public marker')
        self.assertEqual(calls,['timer','connection','shutdown1','socket1','shutdown2','socket2','release'])
    def test_normal_cleanup_returns_public_marker(self):
        f=self.fixtures();self.assertEqual(self.extracted()(*f[:4]),'public-marker')
        self.assertEqual(f[4],['timer','connection','shutdown1','socket1','shutdown2','socket2','release'])
    def test_timer_error_still_attempts_every_stage(self):self.expect_safe_denial(self.fixtures({'timer':RuntimeError}))
    def test_connection_close_error_is_sanitized(self):self.expect_safe_denial(self.fixtures({'connection':RuntimeError}))
    def test_socket_shutdown_error_does_not_skip_tail_or_slot(self):self.expect_safe_denial(self.fixtures({'shutdown1':RuntimeError}))
    def test_socket_close_error_does_not_skip_tail_or_slot(self):self.expect_safe_denial(self.fixtures({'socket1':RuntimeError}))
    def test_socket_close_oserror_withholds_success(self):self.expect_safe_denial(self.fixtures({'socket1':OSError}))
    def test_already_closed_shutdown_oserror_remains_benign(self):
        f=self.fixtures({'shutdown1':OSError});self.assertEqual(self.extracted()(*f[:4]),'public-marker')
        self.assertEqual(f[4][-1],'release')
    def test_slot_release_failure_is_sanitized(self):self.expect_safe_denial(self.fixtures({'release':ValueError}))
    def test_timer_callback_retirement_does_not_expose_error(self):
        f=self.fixtures({'shutdown1':RuntimeError,'socket1':RuntimeError})
        try:result=self.extracted(callback=True)(*f[:4])
        except Exception:self.fail('callback exposed a cleanup exception')
        self.assertTrue(result);self.assertEqual(f[4],['shutdown1','socket1','shutdown2','socket2'])
    def test_real_slot_restored_on_pre_network_denial(self):
        owner=object.__new__(module.MutualTlsJsonTransport)
        owner.slots=threading.BoundedSemaphore(1);owner.context=object()
        with patch.object(module,'tls_context',side_effect=ValueError('public rejection')):
            with self.assertRaises(module.CustodyDenied) as caught:owner.exchange({'protocol':'public-fixture'})
        self.assertEqual(str(caught.exception),'CHECKPOINT_TRANSPORT_UNCERTAIN')
        self.assertTrue(owner.slots.acquire(blocking=False));owner.slots.release()
    def test_state_allocation_failure_never_claims_slot(self):
        from unittest.mock import Mock
        owner=object.__new__(module.MutualTlsJsonTransport);owner.slots=Mock()
        with patch.object(module.threading,'Event',side_effect=RuntimeError('public allocation failure')):
            try:owner.exchange({'protocol':'public-fixture'})
            except Exception as error:
                self.assertIs(type(error),module.CustodyDenied)
                self.assertEqual(str(error),'CHECKPOINT_TRANSPORT_UNAVAILABLE')
            else:self.fail('allocation must deny')
        owner.slots.acquire.assert_not_called();owner.slots.release.assert_not_called()

if __name__=='__main__':unittest.main()
