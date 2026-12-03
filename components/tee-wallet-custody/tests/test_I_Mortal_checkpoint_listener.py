"""I_Mortal extracted listener retirement, no bind, threads, TLS keys or sockets."""
import ast,inspect,socket,threading,unittest
from types import SimpleNamespace
from unittest.mock import patch
import imortal_custody.mtls as module

class Raw:
    def __init__(self,name):self.name=name;self.calls=[];self.closed=False;self.shutdown_error=None;self.close_error=None;self.shutdown_modes=[]
    def settimeout(self,value):self.calls.append('timeout')
    def shutdown(self,*args):
        self.calls.append('shutdown')
        self.shutdown_modes.extend(args)
        if self.shutdown_error:raise self.shutdown_error('public fixture failure')
    def close(self):
        self.calls.append('close')
        if self.close_error:raise self.close_error('public fixture failure')
        self.closed=True
class Secured(Raw):pass
class Timer:
    created=[]
    def __init__(self,seconds,callback):self.seconds=seconds;self.callback=callback;self.started=False;self.cancelled=False;self.created.append(self)
    def start(self):self.started=True
    def cancel(self):self.cancelled=True

class Base:
    def process_request(self,request,address):
        self.events.append('dispatch')
        if self.dispatch_error:raise RuntimeError('public dispatch failure')
    def finish_request(self,request,address):
        self.events.append('handler')
        if self.handler_error:raise RuntimeError('public handler failure')
    def process_request_thread(self,request,address):
        try:self.finish_request(request,address)
        except Exception:self.handle_error(request,address)
        finally:self.shutdown_request(request)
    def shutdown_request(self,request):
        try:request.shutdown(socket.SHUT_WR)
        except OSError:pass
        request.close()

class Tests(unittest.TestCase):
    def setUp(self):
        Timer.created=[]
        for owner,name,value in ((module.socket,'socket',Raw),(module.ssl,'SSLSocket',Secured),(module.threading,'Timer',Timer)):
            p=patch.object(owner,name,value);p.start();self.addCleanup(p.stop)
    def server(self,wrap_error=False):
        raw=Raw('raw');secured=Secured('tls')
        def wrap(request,**kwargs):
            if wrap_error:raise RuntimeError('public handshake failure')
            return secured
        tree=ast.parse(inspect.getsource(module))
        fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='checkpoint_server')
        cls=next(n for n in fn.body if isinstance(n,ast.ClassDef) and n.name=='BoundedServer')
        code=ast.Module(body=[cls],type_ignores=[]);ast.fix_missing_locations(code)
        scope=threading.local()
        namespace=dict(module.__dict__,ThreadingHTTPServer=Base,context=SimpleNamespace(wrap_socket=wrap),request_scope=scope)
        exec(compile(code,'I_Mortal_exact_checkpoint_listener','exec'),namespace)
        owner=object.__new__(namespace['BoundedServer']);owner.slots=threading.BoundedSemaphore(1)
        owner.events=[];owner.dispatch_error=False;owner.handler_error=False
        owner._fixture_scope=scope
        return owner,raw,secured
    def run_worker(self,owner,raw):
        owner.slots.acquire()
        try:owner.process_request_thread(raw,('public-fixture',1))
        except Exception:self.fail('worker exposed cleanup/provider exception')
        self.assertTrue(owner.slots.acquire(blocking=False));owner.slots.release()
    def test_normal_handler_and_owned_tls_retire(self):
        owner,raw,secured=self.server();self.run_worker(owner,raw)
        self.assertEqual(owner.events,['handler']);self.assertTrue(secured.closed)
    def test_handshake_denial_retires_raw(self):
        owner,raw,secured=self.server(wrap_error=True);self.run_worker(owner,raw)
        self.assertTrue(raw.closed);self.assertFalse(secured.closed)
    def test_tls_shutdown_error_does_not_skip_tls_close(self):
        owner,raw,secured=self.server();secured.shutdown_error=RuntimeError
        self.run_worker(owner,raw);self.assertTrue(secured.closed)
    def test_tls_close_error_is_contained(self):
        owner,raw,secured=self.server();secured.close_error=RuntimeError;raw.close_error=RuntimeError
        self.run_worker(owner,raw);self.assertIn('close',secured.calls)
    def test_raw_close_error_is_contained(self):
        owner,raw,_=self.server(wrap_error=True);raw.close_error=RuntimeError
        self.run_worker(owner,raw);self.assertIn('close',raw.calls)
    def test_cleanup_does_not_call_unknown_object(self):
        owner,_,_=self.server();touched=[]
        class Unknown:
            def __getattribute__(self,name):touched.append(name);raise AssertionError('unknown lookup')
        owner.shutdown_request(Unknown());self.assertEqual(touched,[])
    def test_instance_close_override_not_invoked(self):
        owner,_,secured=self.server();touched=[];secured.close=lambda:touched.append(True)
        owner.shutdown_request(secured);self.assertTrue(secured.closed);self.assertEqual(touched,[])
    def test_full_pool_rejects_and_retires_raw(self):
        owner,raw,_=self.server();owner.slots.acquire()
        owner.process_request(raw,('public-fixture',1))
        self.assertTrue(raw.closed);self.assertFalse(owner.slots.acquire(blocking=False))
        self.assertEqual(owner.events,[]);owner.slots.release()
    def test_dispatch_failure_sanitized_and_slot_restored(self):
        owner,raw,_=self.server();owner.dispatch_error=True
        try:owner.process_request(raw,('public-fixture',1))
        except Exception as error:
            self.assertIs(type(error),module.CustodyDenied);self.assertEqual(str(error),'CHECKPOINT_SERVER_DISPATCH_UNCERTAIN')
        else:self.fail('dispatch must deny')
        self.assertTrue(raw.closed);self.assertTrue(owner.slots.acquire(blocking=False));owner.slots.release()
    def test_release_failure_is_sanitized(self):
        owner,raw,_=self.server()
        def fail():raise ValueError('public release failure')
        owner.slots=SimpleNamespace(release=fail)
        try:owner.process_request_thread(raw,('public-fixture',1))
        except Exception as error:
            self.assertIs(type(error),module.CustodyDenied);self.assertEqual(str(error),'CHECKPOINT_SERVER_CAPACITY_UNCERTAIN')
        else:self.fail('capacity uncertainty must deny')

if __name__=='__main__':unittest.main()
