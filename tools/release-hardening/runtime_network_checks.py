"""Integration checks ONLY for the isolated Linux runtime fixture.

Synthetic TLS keys exist briefly in private tmpfs files for SSLContext's file API;
they are never account/wallet keys or persisted/exported with test evidence.
No public network, credentials, HSM signing or production activation is used.
"""
import ctypes
from datetime import datetime,timedelta,timezone
import os
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption

def exchange(client_context,server_context,hostname):
    incoming,outgoing,peer_in,peer_out=(ssl.MemoryBIO() for _ in range(4))
    client=client_context.wrap_bio(incoming,outgoing,server_hostname=hostname)
    server=server_context.wrap_bio(peer_in,peer_out,server_side=True)
    complete=[False,False]
    for _ in range(64):
        for i,endpoint in enumerate((client,server)):
            if not complete[i]:
                try:endpoint.do_handshake();complete[i]=True
                except (ssl.SSLWantReadError,ssl.SSLWantWriteError):pass
        if outgoing.pending:peer_in.write(outgoing.read())
        if peer_out.pending:incoming.write(peer_out.read())
        if all(complete):
            client.write(b'fixture-proof');peer_in.write(outgoing.read())
            if server.read()!=b'fixture-proof':raise AssertionError('TLS_APPLICATION_DATA_MISMATCH')
            return client.version()
    raise AssertionError('TLS_HANDSHAKE_NOT_COMPLETED')

class NetworkRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='synthetic-tls-',dir='/tmp')
        cls.addClassCleanup(cls.temp.cleanup)
        now=datetime.now(timezone.utc)
        root_key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,'disposable runtime test CA')])
        root=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(root_key.public_key()).serial_number(1).not_valid_before(now-timedelta(days=2)).not_valid_after(now+timedelta(days=2)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True).sign(root_key,hashes.SHA256())
        cls.root_pem=root.public_bytes(Encoding.PEM).decode('ascii')
        cls.servers={}
        for label,expired in (('valid',False),('expired',True)):
            key=ec.generate_private_key(ec.SECP256R1())
            subject=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,'runtime.fixture.invalid')])
            cert=x509.CertificateBuilder().subject_name(subject).issuer_name(name).public_key(key.public_key()).serial_number(2 if expired else 3).not_valid_before(now-timedelta(days=2)).not_valid_after(now+timedelta(days=-1 if expired else 1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectAlternativeName([x509.DNSName('runtime.fixture.invalid')]),critical=False).add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),critical=False).sign(root_key,hashes.SHA256())
            certfile=Path(cls.temp.name)/(label+'.crt');keyfile=Path(cls.temp.name)/(label+'.key')
            for p,raw in ((certfile,cert.public_bytes(Encoding.PEM)),(keyfile,key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()))):
                fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as output:output.write(raw)
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(certfile,keyfile)
            # SSLContext has loaded the fixture: remove its private tmpfs key now.
            keyfile.unlink();certfile.unlink();cls.servers[label]=context
    def trusted_client(self):
        return ssl.create_default_context(cadata=self.root_pem)
    def test_explicit_provider_and_tls_defaults(self):
        lib=ctypes.CDLL('/lib/x86_64-linux-gnu/libcrypto.so.3')
        available=lib.OSSL_PROVIDER_available;available.argtypes=[ctypes.c_void_p,ctypes.c_char_p];available.restype=ctypes.c_int
        self.assertEqual(available(None,b'default'),1)
        self.assertEqual(available(None,b'legacy'),0)
        self.assertEqual(available(None,b'fips'),0)
        context=ssl.create_default_context()
        self.assertTrue(context.check_hostname);self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
        self.assertGreaterEqual(context.minimum_version,ssl.TLSVersion.TLSv1_2)
    def test_hosts_file_resolves_both_families(self):
        # AF_UNSPEC address selection depends on interfaces configured in the
        # fresh network namespace. Verify each requested family explicitly.
        for family,expected in ((socket.AF_INET,'127.0.0.1'),(socket.AF_INET6,'::1')):
            with self.subTest(family=family):
                addresses={row[4][0] for row in socket.getaddrinfo('localhost',443,family=family,type=socket.SOCK_STREAM)}
                self.assertEqual(addresses,{expected})
    def test_fixture_host_is_resolved_without_external_dns(self):
        addresses={row[4][0] for row in socket.getaddrinfo('runtime.fixture.invalid',443,type=socket.SOCK_STREAM)}
        self.assertEqual(addresses,{'192.0.2.10'})
    def test_unreachable_dns_does_not_become_an_address(self):
        with self.assertRaises(socket.gaierror):socket.getaddrinfo('not-in-fixture.invalid',443,type=socket.SOCK_STREAM)
    def test_valid_tls_peer_and_application_data(self):
        self.assertIn(exchange(self.trusted_client(),self.servers['valid'],'runtime.fixture.invalid'),('TLSv1.2','TLSv1.3'))
    def test_wrong_hostname_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):exchange(self.trusted_client(),self.servers['valid'],'wrong.fixture.invalid')
    def test_untrusted_ca_rejected_by_real_candidate_store(self):
        with self.assertRaises(ssl.SSLCertVerificationError):exchange(ssl.create_default_context(),self.servers['valid'],'runtime.fixture.invalid')
    def test_expired_peer_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):exchange(self.trusted_client(),self.servers['expired'],'runtime.fixture.invalid')

if __name__=='__main__':raise SystemExit('ISOLATED_RUNTIME_FIXTURE_RUNNER_REQUIRED')
