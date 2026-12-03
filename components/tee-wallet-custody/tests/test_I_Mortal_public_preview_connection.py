"""I_Mortal request lifecycle/wire tests; fake clocks/public bytes, no sockets."""
from pathlib import Path
import sys,hashlib,unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'components/public-ui-preview'))
from preview_adapter import PublicPreviewAdapter,PreviewReply
from preview_http import PublicPreviewHttp,MAX_REQUEST
from preview_connection import PublicPreviewConnection,encode_public_reply,MAX_CHUNKS
RAW=b'GET / HTTP/1.1\r\nHost: localhost:8765\r\n\r\n'
class Clock:
    now=0.0
    def __call__(self):return self.now
class PreviewConnectionTests(unittest.TestCase):
    def setUp(self):
        data=b'0123456789';self.http=PublicPreviewHttp(PublicPreviewAdapter((('index.html',10,hashlib.sha256(data).hexdigest(),data),)),'localhost:8765');self.clock=Clock()
    def connection(self):return PublicPreviewConnection(self.http,clock=self.clock)
    def test_exact_reply_wire(self):
        wire=encode_public_reply(self.http.respond_request(RAW));head,body=wire.split(b'\r\n\r\n');self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'));self.assertEqual(body,b'0123456789')
    def test_head_serialization_preserves_length_without_body(self):
        reply=self.http.respond_request(RAW.replace(b'GET ',b'HEAD '));wire=encode_public_reply(reply,head=True);self.assertIn(b'Content-Length: 10',wire);self.assertEqual(wire.split(b'\r\n\r\n')[1],b'')
    def test_partial_range_metadata_is_checked(self):
        raw=RAW.replace(b'\r\n\r\n',b'\r\nRange: bytes=1-3\r\n\r\n');wire=encode_public_reply(self.http.respond_request(raw));self.assertIn(b'206 Partial Content',wire);self.assertTrue(wire.endswith(b'123'))
    def test_header_injection_duplicates_and_length_mismatch_rejected(self):
        reply=self.http.respond_request(RAW)
        for headers in [reply.headers+(('Set-Cookie','public_test_canary'),),reply.headers+(('Content-Length','10'),),tuple((k,'11' if k=='Content-Length' else v) for k,v in reply.headers),tuple((k,'text/html\r\nX: x' if k=='Content-Type' else v) for k,v in reply.headers)]:
            with self.assertRaisesRegex(ValueError,'^PUBLIC_PREVIEW_REPLY_INVALID$'):encode_public_reply(PreviewReply(200,headers,reply.body))
    def test_nonpublic_error_body_is_not_serialized(self):
        reply=self.http.respond_request(RAW.replace(b'GET ',b'POST '));fake=PreviewReply(reply.status,tuple((k,'18' if k=='Content-Length' else v) for k,v in reply.headers),b'public_test_canary')
        with self.assertRaises(ValueError):encode_public_reply(fake)
    def test_fragmented_request_dispatches_once(self):
        conn=self.connection();self.assertIsNone(conn.receive(RAW[:12]));wire=conn.receive(RAW[12:]);self.assertTrue(wire.endswith(b'0123456789'));self.assertTrue(conn.closed);self.assertIsNone(conn.receive(RAW))
    def test_byte_limit_closes_before_dispatch(self):
        conn=self.connection()
        with patch('preview_connection.PublicPreviewHttp.respond_request') as adapter:
            self.assertIsNone(conn.receive(b'x'*(MAX_REQUEST+1)));self.assertTrue(conn.closed);adapter.assert_not_called()
    def test_chunk_limit_closes_without_header(self):
        conn=self.connection()
        for _ in range(MAX_CHUNKS):self.assertIsNone(conn.receive(b'x'))
        self.assertIsNone(conn.receive(b'x'));self.assertTrue(conn.closed)
    def test_eof_and_active_input_close_without_dispatch(self):
        class Active:
            def __len__(self):raise AssertionError('active input')
        for value in [b'',Active(),bytearray(b'x')]:
            conn=self.connection();self.assertIsNone(conn.receive(value));self.assertTrue(conn.closed)
    def test_expiry_poll_cannot_resume_partial_request(self):
        conn=self.connection();conn.receive(RAW[:10]);self.clock.now=5.0;self.assertFalse(conn.poll());self.assertIsNone(conn.receive(RAW[10:]));self.assertTrue(conn.closed)
    def test_backward_and_nonfinite_clock_fail_closed(self):
        for now in [-1.0,float('nan'),float('inf')]:
            self.clock.now=0.0;conn=self.connection();self.clock.now=now;self.assertFalse(conn.poll())
    def test_cancel_during_adapter_suppresses_response(self):
        conn=self.connection();original=PublicPreviewHttp.respond_request
        def cancel(http,raw):conn.close();return original(http,raw)
        with patch('preview_connection.PublicPreviewHttp.respond_request',cancel):self.assertIsNone(conn.receive(RAW))
        self.assertTrue(conn.closed)
    def test_expiry_during_adapter_suppresses_response(self):
        conn=self.connection();original=PublicPreviewHttp.respond_request
        def expire(http,raw):self.clock.now=5.0;return original(http,raw)
        with patch('preview_connection.PublicPreviewHttp.respond_request',expire):self.assertIsNone(conn.receive(RAW))
    def test_invalid_configuration_never_accepts_provider_objects(self):
        for http,clock in [(object(),self.clock),(self.http,lambda:True),(self.http,lambda:float('nan'))]:
            with self.assertRaises(ValueError):PublicPreviewConnection(http,clock=clock)
if __name__=='__main__':unittest.main(verbosity=2)
