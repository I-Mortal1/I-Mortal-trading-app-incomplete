"""Actual loopback TLS with temporary test CA; no external provider traffic.

Only the test socket subclass maps the fixed public peer onto loopback. The
production route policy has no private-peer/test switch.
"""
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from imortal_custody.common import CustodyDenied, digest
from imortal_custody.https_egress import HttpsRoute, PinnedHttpsJsonTransport


class HttpsEgressTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        now = datetime.datetime.now(datetime.timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ephemeral fixture CA')])
        key = ec.generate_private_key(ec.SECP256R1())
        ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
              .public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-datetime.timedelta(minutes=1))
              .not_valid_after(now+datetime.timedelta(hours=1))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
              .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                  key_encipherment=False, data_encipherment=False, key_agreement=False,
                  key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), True)
              .sign(key, hashes.SHA256()))
        server_key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(x509.Name([
                    x509.NameAttribute(NameOID.COMMON_NAME, 'api.example.invalid')]))
                .issuer_name(name).public_key(server_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now-datetime.timedelta(minutes=1))
                .not_valid_after(now+datetime.timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('api.example.invalid')]), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                .sign(key, hashes.SHA256()))
        (root/'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        (root/'server.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        p = root/'server.key'
        p.write_bytes(server_key.private_bytes(serialization.Encoding.PEM,
                       serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        p.chmod(0o600)
        cls.pin = cert.fingerprint(hashes.SHA256()).hex()
        cls.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_context.minimum_version = ssl.TLSVersion.TLSv1_3
        cls.server_context.load_cert_chain(str(root/'server.pem'), str(p))
        cls.client_context = ssl.create_default_context(cafile=str(root/'ca.pem'))
        cls.client_context.minimum_version = ssl.TLSVersion.TLSv1_3

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def exchange(self, *, pin=None, slow=False, timeout=2, encoding='json'):
        observed = []
        ctx = self.server_context
        class Server(ThreadingHTTPServer):
            daemon_threads = True
            def get_request(self):
                raw, address = super().get_request()
                raw.settimeout(3)
                return ctx.wrap_socket(raw, server_side=True), address
            def handle_error(self, *args): pass
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_POST(self):
                observed.append(self.rfile.read(int(self.headers['Content-Length'])))
                if slow:
                    # Header trickling would evade per-read timeouts. The client
                    # watchdog must terminate the overall exchange instead.
                    try:
                        for _ in range(30):
                            self.wfile.write(b'H');self.wfile.flush();time.sleep(.05)
                    except OSError: pass
                    return
                wire = b'{"price":"1"}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(wire)))
                self.end_headers();self.wfile.write(wire)
        server = Server(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True);thread.start()
        original_socket = socket.socket
        class FixtureSocket(original_socket):
            def connect(self, address):
                if address != ('8.8.8.8', 443): raise AssertionError('unexpected peer')
                return super().connect(('127.0.0.1', server.server_port))
        route = HttpsRoute('https://api.example.invalid', '8.8.8.8', pin or self.pin,
                          'a'*64, frozenset({('POST', '/quote')}), request_encoding=encoding)
        transport = PinnedHttpsJsonTransport(routes={'market': route}, context=self.client_context,
            route_authority=lambda *_:True,
            validate_request=lambda r,p:p=={'asset':'ETH'},
            validate_response=lambda r,p:p if set(p)=={'price'} else (_ for _ in ()).throw(ValueError()),
            timeout=timeout)
        payload = {'asset':'ETH'}
        request = {'protocol':'imortal-egress-request-v1','route':'market','origin':route.origin,
                   'method':'POST','path':'/quote','payload_digest':digest(payload),
                   'classification':'public-market','subject_digest':'b'*64,'policy_digest':'a'*64}
        try:
            with patch('imortal_custody.https_egress.socket.socket', FixtureSocket):
                return transport.exchange(request,payload,authorize=lambda:True), observed
        finally:
            server.shutdown();server.server_close();thread.join(timeout=2)
            self.observed = observed

    def test_real_chain_hostname_pin_and_json_exchange(self):
        result, observed = self.exchange()
        self.assertEqual(result, {'price':'1'})
        self.assertEqual(observed, [b'{"asset":"ETH"}'])

    def test_real_tls_form_exchange(self):
        result, observed = self.exchange(encoding='form')
        self.assertEqual(result, {'price':'1'})
        self.assertEqual(observed, [b'asset=ETH'])

    def test_wrong_pin_transmits_no_http_payload(self):
        with self.assertRaises(CustodyDenied): self.exchange(pin='0'*64)
        self.assertEqual(self.observed, [])

    def test_overall_deadline_interrupts_trickling_headers(self):
        start = time.monotonic()
        with self.assertRaises(CustodyDenied): self.exchange(slow=True, timeout=.2)
        self.assertLess(time.monotonic()-start, 1.4)
        self.assertEqual(len(self.observed), 1)


if __name__ == '__main__': unittest.main()
