"""I_Mortal actual HTTP parser over public BytesIO; no socket/TLS or keys."""
import ast,inspect,io,unittest
from types import SimpleNamespace
from unittest.mock import Mock
import imortal_custody.mtls as module

class Tests(unittest.TestCase):
    def handler(self,wire=b'',budget=lambda:5):
        fn=next(n for n in ast.parse(inspect.getsource(module)).body if isinstance(n,ast.FunctionDef) and n.name=='checkpoint_server')
        cls=next(n for n in fn.body if isinstance(n,ast.ClassDef) and n.name=='Handler')
        tree=ast.Module(body=[cls],type_ignores=[]);ast.fix_missing_locations(tree)
        protocol=Mock();protocol.handle.return_value={'ok':True}
        scope=dict(module.__dict__,protocol=protocol)
        exec(compile(tree,'I_Mortal_exact_HTTP_handler','exec'),scope)
        owner=object.__new__(scope['Handler'])
        owner.rfile=io.BytesIO(wire);owner.wfile=io.BytesIO()
        owner.server=SimpleNamespace(_check_request_budget=budget)
        owner.connection=SimpleNamespace(settimeout=lambda _:None,getpeercert=lambda **_:b'public-cert')
        owner.client_address=('public-fixture',1)
        owner.requestline='';owner.command='POST'
        return owner,protocol

    def assert_empty_rejection(self,owner,code):
        wire=owner.wfile.getvalue()
        self.assertTrue(wire.startswith(b'HTTP/1.0 '+str(code).encode()+b' '),wire)
        headers,body=wire.split(b'\r\n\r\n',1)
        self.assertEqual(body,b'')
        self.assertIn(b'Content-Length: 0',headers)
        self.assertIn(b'Connection: close',headers)
        for marker in (b'Python',b'BaseHTTP',b'I_Mortal_PUBLIC_MARKER',b'<!DOCTYPE'):
            self.assertNotIn(marker,wire)
        self.assertTrue(owner.close_connection)

    def test_unsupported_method_is_empty_nonreflecting_rejection(self):
        owner,protocol=self.handler(b'I_Mortal_PUBLIC_MARKER / HTTP/1.1\r\nHost: fixture\r\n\r\n')
        owner.handle_one_request();protocol.handle.assert_not_called()
        self.assert_empty_rejection(owner,501)

    def test_bad_request_line_is_empty_rejection(self):
        owner,protocol=self.handler(b'GET / I_Mortal_PUBLIC_MARKER HTTP/1.1\r\n\r\n')
        owner.handle_one_request();protocol.handle.assert_not_called()
        self.assert_empty_rejection(owner,400)

    def test_header_count_rejection_is_empty(self):
        wire=b'POST /v1/checkpoint HTTP/1.1\r\n'+b'X-Public: fixture\r\n'*101+b'\r\n'
        owner,protocol=self.handler(wire);owner.handle_one_request()
        protocol.handle.assert_not_called();self.assert_empty_rejection(owner,431)

    def test_error_message_and_explanation_are_not_reflected(self):
        owner,_=self.handler();owner.request_version='HTTP/1.1'
        owner.send_error(400,'I_Mortal_PUBLIC_MARKER','I_Mortal_PUBLIC_MARKER')
        self.assert_empty_rejection(owner,400)

    def test_expired_error_response_is_withheld(self):
        def expired():raise module.CustodyDenied('public expiry')
        owner,_=self.handler(budget=expired);owner.request_version='HTTP/1.1'
        owner.send_error(400,'I_Mortal_PUBLIC_MARKER')
        self.assertEqual(owner.wfile.getvalue(),b'');self.assertTrue(owner.close_connection)

    def test_success_uses_project_banner_and_preserves_public_reply(self):
        body=b'{"public":true}'
        wire=b'POST /v1/checkpoint HTTP/1.1\r\nHost: fixture\r\nContent-Type: application/json\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body
        owner,protocol=self.handler(wire);owner.handle_one_request()
        protocol.handle.assert_called_once()
        response=owner.wfile.getvalue()
        self.assertIn(b'Server: I_Mortal\r\n',response)
        self.assertNotIn(b'Python',response);self.assertNotIn(b'BaseHTTP',response)
        self.assertEqual(response.split(b'\r\n\r\n',1)[1],b'{"ok":true}')

if __name__=='__main__':unittest.main()
