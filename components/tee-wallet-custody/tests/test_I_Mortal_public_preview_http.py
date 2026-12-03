"""I_Mortal HTTP byte tests; no listener, real headers, keys or credentials."""
from pathlib import Path
import sys,hashlib,unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'components/public-ui-preview'))
from preview_adapter import PublicPreviewAdapter
from preview_http import PublicPreviewHttp,MAX_REQUEST

def request(method='GET',target='/',extra=(),host='127.0.0.1:8765'):
    return (f'{method} {target} HTTP/1.1\r\nHost: {host}\r\n'+''.join(f'{k}: {v}\r\n' for k,v in extra)+'\r\n').encode('ascii')
class PreviewHttpTests(unittest.TestCase):
    def setUp(self):
        data=b'0123456789';self.adapter=PublicPreviewAdapter((('index.html',10,hashlib.sha256(data).hexdigest(),data),));self.http=PublicPreviewHttp(self.adapter,'127.0.0.1:8765')
    def test_exact_public_response_and_connection_close(self):
        value=self.http.respond_request(request());self.assertEqual((value.status,value.body),(200,b'0123456789'));self.assertEqual(dict(value.headers)['Connection'],'close')
    def test_head_has_no_body_and_same_representation_length(self):
        value=self.http.respond_request(request('HEAD'));self.assertEqual(value.body,b'');self.assertEqual(dict(value.headers)['Content-Length'],'10')
    def test_host_is_required_exact_and_not_duplicated(self):
        for raw in [request(host='other.example'),request().replace(b'Host: 127.0.0.1:8765\r\n',b''),request(extra=(('host','127.0.0.1:8765'),))]:self.assertEqual(self.http.respond_request(raw).status,400)
    def test_credentials_and_framing_headers_never_reach_asset_adapter(self):
        for name in ['Authorization','Proxy-Authorization','Cookie','Content-Length','Transfer-Encoding','Expect','Upgrade','X-API-Key','X-Test-Token']:
            with patch('preview_http.PublicPreviewAdapter.respond') as adapter:
                value=self.http.respond_request(request(extra=((name,'public_test_canary'),)));self.assertEqual(value.status,400);self.assertNotIn(b'public_test_canary',value.body);adapter.assert_not_called()
    def test_folded_nonascii_and_duplicate_headers_rejected(self):
        for raw in [request().replace(b'Host:',b' Host:'),request(extra=(('Accept','x'),('accept','y'))),request().replace(b'Host:',b'X: \xff\r\nHost:'),request().replace(b'\r\n',b'\n')]:self.assertEqual(self.http.respond_request(raw).status,400)
    def test_single_media_range_closed_open_and_suffix(self):
        for value,body,content in [('bytes=1-3',b'123','bytes 1-3/10'),('bytes=7-',b'789','bytes 7-9/10'),('bytes=-2',b'89','bytes 8-9/10'),('bytes=8-999',b'89','bytes 8-9/10')]:
            reply=self.http.respond_request(request(extra=(('Range',value),)));self.assertEqual(reply.status,206);self.assertEqual(reply.body,body);self.assertEqual(dict(reply.headers)['Content-Range'],content)
    def test_invalid_or_unsatisfiable_ranges_are_fixed(self):
        for value in ['bytes=10-','bytes=3-1','bytes=-0','bytes=-','bytes='+('9'*50)+'-']:
            reply=self.http.respond_request(request(extra=(('Range',value),)));self.assertEqual(reply.status,416);self.assertEqual(dict(reply.headers)['Content-Range'],'bytes */10')
    def test_head_unknown_units_multirange_and_if_range_use_full_response(self):
        for method,extra in [('HEAD',(('Range','bytes=1-3'),)),('GET',(('Range','items=0-1'),)),('GET',(('Range','bytes=0-1,3-4'),)),('GET',(('Range','bytes=1-3'),('If-Range','public-validator')))]:
            reply=self.http.respond_request(request(method,extra=extra));self.assertEqual(reply.status,200);self.assertEqual(len(reply.body),0 if method=='HEAD' else 10)
    def test_bodies_and_pipelined_requests_never_forward(self):
        for raw in [request()+b'x',request()+request()]:self.assertEqual(self.http.respond_request(raw).status,400)
    def test_non_read_methods_are_denied(self):
        for method in ['POST','PUT','DELETE','CONNECT','OPTIONS']:self.assertEqual(self.http.respond_request(request(method)).status,405)
    def test_limits_active_types_and_protocol_versions(self):
        class Active:
            def __len__(self):raise AssertionError('active input')
        for raw in [Active(),bytearray(request()),b'x'*(MAX_REQUEST+1),request().replace(b'HTTP/1.1',b'HTTP/1.0')]:self.assertEqual(self.http.respond_request(raw).status,400)
    def test_constructor_denies_non_loopback_or_active_provider(self):
        for host in ['example.com:8765','0.0.0.0:8765','localhost:65536','localhost:0']:
            with self.assertRaises(ValueError):PublicPreviewHttp(self.adapter,host)
        with self.assertRaises(ValueError):PublicPreviewHttp(object(),'localhost:8765')
    def test_provider_failure_never_reflects_diagnostic(self):
        with patch('preview_http.PublicPreviewAdapter.respond',side_effect=RuntimeError('public_test_canary')):
            reply=self.http.respond_request(request());self.assertEqual(reply.status,503);self.assertNotIn(b'public_test_canary',reply.body)
if __name__=='__main__':unittest.main(verbosity=2)
