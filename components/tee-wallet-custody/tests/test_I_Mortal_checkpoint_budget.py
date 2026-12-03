"""I_Mortal simulated listener budgets; no sockets, keys, binding or threads."""
import ast,inspect,io,socket,unittest
from email.message import Message
from types import SimpleNamespace
from unittest.mock import Mock,patch
import imortal_custody.mtls as module
import test_I_Mortal_checkpoint_listener as fixture

class HTTPBase:
    def send_response(self,code):self.responses.append(code)
    def send_header(self,*args):pass
    def end_headers(self):pass
    def setup(self):pass

class Tests(unittest.TestCase):
    def worker(self):
        case=fixture.Tests('test_normal_handler_and_owned_tls_retire');case.setUp();self.addCleanup(case.doCleanups)
        return case,*case.server()
    def test_timer_is_bounded_cancelled_and_scope_removed(self):
        case,owner,raw,_=self.worker();case.run_worker(owner,raw)
        self.assertEqual(len(fixture.Timer.created),1)
        timer=fixture.Timer.created[0];self.assertEqual(timer.seconds,10.0)
        self.assertTrue(timer.started);self.assertTrue(timer.cancelled)
        self.assertFalse(hasattr(owner._fixture_scope,'current'))
        self.assertTrue(hasattr(owner,'_check_request_budget'))
        with self.assertRaises(module.CustodyDenied):owner._check_request_budget()
    def test_timeout_interrupts_both_directions_and_denies_budget(self):
        case,owner,raw,secured=self.worker();observed=[]
        def finish(request,address):
            try:
                fixture.Timer.created[-1].callback();owner._check_request_budget()
            except Exception as error:observed.append(type(error))
            else:observed.append(None)
        owner.finish_request=finish;case.run_worker(owner,raw)
        self.assertEqual(observed,[module.CustodyDenied])
        self.assertIn(socket.SHUT_RDWR,raw.shutdown_modes);self.assertIn(socket.SHUT_RDWR,secured.shutdown_modes)
    def test_elapsed_check_denies_when_timer_delivery_is_late(self):
        self.assertTrue(hasattr(module,'time'),'elapsed-time guard absent')
        case,owner,raw,_=self.worker();clock=[0.0];observed=[]
        def finish(request,address):
            clock[0]=11.0
            try:owner._check_request_budget()
            except Exception as error:observed.append(type(error))
            else:observed.append(None)
        owner.finish_request=finish
        with patch.object(module.time,'monotonic',side_effect=lambda:clock[0]):case.run_worker(owner,raw)
        self.assertEqual(observed,[module.CustodyDenied])
    def test_expiry_during_wrap_retires_new_tls_without_handler(self):
        case,owner,raw,secured=self.worker()
        context=owner.process_request_thread.__func__.__globals__['context']
        def wrap(request,**kwargs):
            if fixture.Timer.created:fixture.Timer.created[-1].callback()
            return secured
        context.wrap_socket=wrap;case.run_worker(owner,raw)
        self.assertEqual(owner.events,[]);self.assertTrue(secured.closed)
    def test_event_failure_still_retires_request_and_slot(self):
        case,owner,raw,_=self.worker()
        with patch.object(module.threading,'Event',side_effect=RuntimeError('public allocation failure')):
            case.run_worker(owner,raw)
        self.assertTrue(raw.closed);self.assertEqual(fixture.Timer.created,[])
    def handler(self,budget):
        protocol=Mock();protocol.handle.return_value={'ok':True}
        tree=ast.parse(inspect.getsource(module))
        fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='checkpoint_server')
        cls=next(n for n in fn.body if isinstance(n,ast.ClassDef) and n.name=='Handler')
        code=ast.Module(body=[cls],type_ignores=[]);ast.fix_missing_locations(code)
        namespace=dict(module.__dict__,BaseHTTPRequestHandler=HTTPBase,protocol=protocol)
        exec(compile(code,'I_Mortal_exact_checkpoint_budget_handler','exec'),namespace)
        owner=object.__new__(namespace['Handler']);owner.responses=[]
        owner.server=SimpleNamespace(_check_request_budget=budget)
        owner.connection=SimpleNamespace(settimeout=lambda _:None,getpeercert=lambda **kwargs:b'public-cert')
        raw=b'{"public":true}';owner.rfile=io.BytesIO(raw);owner.wfile=io.BytesIO()
        owner.path='/v1/checkpoint';owner.headers=Message()
        owner.headers['Content-Type']='application/json';owner.headers['Content-Length']=str(len(raw))
        return owner,protocol,raw
    def test_expiry_after_body_prevents_protocol_dispatch(self):
        expired=[False]
        def budget():
            if expired[0]:raise module.CustodyDenied('public expiry')
            return 5
        owner,protocol,raw=self.handler(budget)
        def read(count):expired[0]=True;return raw
        owner.rfile=SimpleNamespace(read=read);owner.do_POST()
        protocol.handle.assert_not_called();self.assertEqual(owner.responses,[503])
    def test_expiry_during_protocol_withholds_success_reply(self):
        expired=[False]
        def budget():
            if expired[0]:raise module.CustodyDenied('public expiry')
            return 5
        owner,protocol,_=self.handler(budget)
        def handle(*args):expired[0]=True;return {'ok':True}
        protocol.handle.side_effect=handle;owner.do_POST()
        protocol.handle.assert_called_once();self.assertEqual(owner.responses,[503])
        self.assertEqual(owner.wfile.getvalue(),b'')
    def test_write_failure_does_not_append_second_response(self):
        owner,protocol,_=self.handler(lambda:5)
        def write(data):raise OSError('public write failure')
        owner.wfile=SimpleNamespace(write=write);owner.do_POST()
        protocol.handle.assert_called_once();self.assertEqual(owner.responses,[200])
    def test_normal_public_reply_preserved(self):
        owner,protocol,_=self.handler(lambda:5);owner.do_POST()
        protocol.handle.assert_called_once();self.assertEqual(owner.responses,[200])
        self.assertEqual(owner.wfile.getvalue(),b'{"ok":true}')
    def test_missing_budget_denies_before_protocol(self):
        def budget():raise module.CustodyDenied('public missing budget')
        owner,protocol,_=self.handler(budget);owner.do_POST()
        protocol.handle.assert_not_called();self.assertEqual(owner.responses,[503])

if __name__=='__main__':unittest.main()
