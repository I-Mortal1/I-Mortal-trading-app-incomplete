"""I_Mortal mocked numeric checkpoint transport; no keys/network/TLS handshakes."""
import hashlib,ssl,unittest
from unittest.mock import Mock,patch
from imortal_custody.common import CustodyDenied
from imortal_custody.mtls import MutualTlsJsonTransport as Transport
class Tests(unittest.TestCase):
    def setUp(self):
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);self.context.minimum_version=ssl.TLSVersion.TLSv1_3
        self.cert=b'public synthetic certificate';self.pin=hashlib.sha256(self.cert).hexdigest()
    def transport(self,**changes):
        args=dict(context=self.context,server_certificate_sha256=self.pin,peer_ip='10.0.0.2');args.update(changes)
        return Transport('https://checkpoint.example.invalid/v1/checkpoint',**args)
    def fixtures(self):
        raw=Mock();secured=Mock();secured.getpeercert.return_value=self.cert
        response=Mock(status=200);response.getheader.return_value='application/json';response.read.return_value=b'{"result":true}'
        connection=Mock();connection.getresponse.return_value=response
        return raw,secured,connection
    def test_missing_peer_and_metadata_aliases_denied(self):
        for ip in (None,'169.254.169.254','100.100.100.200','fd00:ec2::254','64:ff9b::a9fe:a9fe','::ffff:8.8.8.8'):
            with self.subTest(ip=ip),self.assertRaises(CustodyDenied):self.transport(peer_ip=ip)
    def test_valid_numeric_route_never_resolves_or_reconnects(self):
        t=self.transport();raw,tls,conn=self.fixtures()
        with patch('imortal_custody.mtls.socket.socket',return_value=raw),patch('imortal_custody.mtls.socket.getaddrinfo',side_effect=AssertionError('DNS')),patch.object(self.context,'wrap_socket',return_value=tls) as wrap,patch('imortal_custody.mtls.http.client.HTTPSConnection',return_value=conn):
            self.assertEqual(t.exchange({'protocol':'public fixture'}),{'result':True})
            raw.connect.assert_called_once_with(('10.0.0.2',443));wrap.assert_called_once_with(raw,server_hostname='checkpoint.example.invalid')
            conn.connect.assert_not_called();self.assertEqual(conn.auto_open,0)
    def test_pin_mismatch_prevents_request(self):
        t=self.transport(server_certificate_sha256='a'*64);raw,tls,conn=self.fixtures()
        with patch('imortal_custody.mtls.socket.socket',return_value=raw),patch.object(self.context,'wrap_socket',return_value=tls),patch('imortal_custody.mtls.http.client.HTTPSConnection',return_value=conn):
            with self.assertRaises(CustodyDenied):t.exchange({})
            conn.request.assert_not_called()
    def test_capacity_denies_before_socket(self):
        t=self.transport(max_connections=1);self.assertTrue(t.slots.acquire(False))
        try:
            with patch('imortal_custody.mtls.socket.socket') as create:
                with self.assertRaises(CustodyDenied):t.exchange({})
                create.assert_not_called()
        finally:t.slots.release()
    def test_connect_failure_is_not_retried_and_releases_slot(self):
        t=self.transport(max_connections=1);raw=Mock();raw.connect.side_effect=OSError('inert failure')
        with patch('imortal_custody.mtls.socket.socket',return_value=raw) as create:
            with self.assertRaises(CustodyDenied):t.exchange({})
            self.assertEqual(create.call_count,1)
        self.assertTrue(t.slots.acquire(False));t.slots.release()
    def test_mutated_profile_denies_before_socket(self):
        t=self.transport();t.peer='10.0.0.3'
        with patch('imortal_custody.mtls.socket.socket') as create:
            with self.assertRaises(CustodyDenied):t.exchange({})
            create.assert_not_called()
    def test_hostname_verification_cannot_be_disabled_after_construction(self):
        t=self.transport();self.context.check_hostname=False
        with patch('imortal_custody.mtls.socket.socket') as create:
            with self.assertRaises(CustodyDenied):t.exchange({})
            create.assert_not_called()
    def test_redirect_response_is_not_followed(self):
        t=self.transport();raw,tls,conn=self.fixtures();conn.getresponse.return_value.status=302
        with patch('imortal_custody.mtls.socket.socket',return_value=raw) as create,patch.object(self.context,'wrap_socket',return_value=tls),patch('imortal_custody.mtls.http.client.HTTPSConnection',return_value=conn):
            with self.assertRaises(CustodyDenied):t.exchange({})
            self.assertEqual(create.call_count,1);self.assertEqual(conn.request.call_count,1)
if __name__=='__main__':unittest.main()
