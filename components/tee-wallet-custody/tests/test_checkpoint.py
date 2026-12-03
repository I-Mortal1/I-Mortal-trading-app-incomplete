"""Local software fixtures; these are not hardware/witness acceptance evidence."""
import copy
import datetime
import hashlib
import ssl
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from imortal_custody.common import CustodyDenied
from imortal_custody.checkpoint import CheckpointStore, CheckpointProtocol, SignedCheckpointClient
from imortal_custody.mtls import MutualTlsJsonTransport, checkpoint_server

STREAM='a'*64
INITIAL={'sequence':0,'head':'b'*64}
NEXT={'sequence':1,'head':'c'*64}
PEER='d'*64

class Witness:
    def __init__(self): self.value=dict(INITIAL); self.fail=False
    def read(self,stream): return dict(self.value)
    def compare_and_swap(self,stream,old,new):
        if self.fail or self.value!=old:return False
        self.value=dict(new);return True

class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'checkpoint.db'
        self.store=CheckpointStore(self.path,create=True,development_mode=True)
        self.store.enroll(STREAM,INITIAL)
        self.key=ed25519.Ed25519PrivateKey.generate()
        self.protocol=CheckpointProtocol(store=self.store,signer=self.key,clients={PEER:{STREAM}},clock=lambda:1000)
        class Transport:
            def exchange(_,request): return self.protocol.handle(request,PEER)
        self.transport=Transport();self.client=self.client_for(self.transport)
    def tearDown(self):self.store.close();self.tmp.cleanup()
    def client_for(self,transport):
        return SignedCheckpointClient(transport=transport,public_key=self.key.public_key().public_bytes_raw(),clock=lambda:1000)
    def test_restart_and_compare_and_swap(self):
        self.assertEqual(self.client.read(STREAM),INITIAL)
        self.assertTrue(self.client.compare_and_swap(STREAM,INITIAL,NEXT))
        self.assertFalse(self.client.compare_and_swap(STREAM,INITIAL,NEXT))
        self.store.close();self.store=CheckpointStore(self.path,development_mode=True)
        self.assertEqual(self.store.read(STREAM),NEXT)
    def test_concurrent_advances_have_one_winner(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes=list(pool.map(lambda _:self.client.compare_and_swap(STREAM,INITIAL,NEXT),range(8)))
        self.assertEqual(outcomes.count(True),1)
    def test_production_requires_witness(self):
        with self.assertRaises(CustodyDenied):CheckpointStore(self.path)
    def test_unknown_stream_and_reset_denied(self):
        with self.assertRaises(CustodyDenied):self.client.read('e'*64)
        with self.assertRaises(CustodyDenied):self.store.enroll(STREAM,INITIAL)
    def test_unapproved_peer_denied(self):
        with self.assertRaises(CustodyDenied):self.protocol.handle({'protocol':'imortal-checkpoint-v1','operation':'read','nonce':'f'*64,'stream':STREAM},'0'*64)
    def test_response_tamper_and_nonce_replay_denied(self):
        captured=[]
        class Transport:
            def exchange(_,request):
                if not captured:captured.append(self.transport.exchange(request))
                return captured[0]
        client=self.client_for(Transport());client.read(STREAM)
        with self.assertRaises(CustodyDenied):client.read(STREAM)
        wire=copy.deepcopy(captured[0]);wire['payload']['result']=NEXT
        class Tamper:
            def exchange(_,request):return wire
        with self.assertRaises(CustodyDenied):self.client_for(Tamper()).read(STREAM)
    def test_expired_receipt_denied(self):
        self.protocol.clock=lambda:900
        with self.assertRaises(CustodyDenied):self.client.read(STREAM)
    def test_witness_detects_rollback_and_uncertain_commit(self):
        self.store.witness=Witness()
        self.assertTrue(self.store.compare_and_swap(STREAM,INITIAL,NEXT))
        self.store.db.execute('UPDATE checkpoints SET sequence=0,head=?',(INITIAL['head'],))
        with self.assertRaises(CustodyDenied):self.store.read(STREAM)
    def test_failed_witness_never_continues(self):
        witness=Witness();witness.fail=True;self.store.witness=witness
        with self.assertRaises(CustodyDenied):self.store.compare_and_swap(STREAM,INITIAL,NEXT)
        with self.assertRaises(CustodyDenied):self.store.read(STREAM)
    def test_invalid_advance_denied(self):
        for bad in ({'sequence':2,'head':'c'*64},{'sequence':1,'head':'b'*64},{'sequence':True,'head':'c'*64}):
            with self.subTest(bad=bad),self.assertRaises(CustodyDenied):self.store.compare_and_swap(STREAM,INITIAL,bad)

class MutualTlsTests(unittest.TestCase):
    setUp=CheckpointTests.setUp
    tearDown=CheckpointTests.tearDown
    client_for=CheckpointTests.client_for
    def test_mutual_tls_transport(self):
        now=datetime.datetime.now(datetime.timezone.utc)
        ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'local test CA')])
        ca=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1))
            .not_valid_after(now+datetime.timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True)
            .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),False)
            .sign(ca_key,hashes.SHA256()))
        root=Path(self.tmp.name);(root/'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        certs={}
        for role in ('server','client'):
            key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            builder=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,role)]))
                .issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if role=='server' else ExtendedKeyUsageOID.CLIENT_AUTH]),False))
            if role=='server':builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False)
            cert=builder.sign(ca_key,hashes.SHA256());certs[role]=cert
            (root/f'{role}.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            p=root/f'{role}.key';p.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));p.chmod(0o600)
        server_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_ctx.verify_mode=ssl.CERT_REQUIRED
        server_ctx.minimum_version=ssl.TLSVersion.TLSv1_3;server_ctx.load_verify_locations(str(root/'ca.pem'))
        server_ctx.load_cert_chain(str(root/'server.pem'),str(root/'server.key'))
        self.protocol.clients={certs['client'].fingerprint(hashes.SHA256()).hex():frozenset({STREAM})}
        server=checkpoint_server(('127.0.0.1',0),context=server_ctx,protocol=self.protocol,max_connections=2)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            context=ssl.create_default_context(cafile=str(root/'ca.pem'));context.minimum_version=ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(str(root/'client.pem'),str(root/'client.key'))
            endpoint=f'https://localhost:{server.server_port}/v1/checkpoint'
            pin=certs['server'].fingerprint(hashes.SHA256()).hex()
            transport=MutualTlsJsonTransport(endpoint,context=context,server_certificate_sha256=pin,peer_ip='127.0.0.1')
            self.assertEqual(self.client_for(transport).read(STREAM),INITIAL)
            wrong=MutualTlsJsonTransport(endpoint,context=context,server_certificate_sha256='0'*64,peer_ip='127.0.0.1')
            with self.assertRaises(CustodyDenied):self.client_for(wrong).read(STREAM)
            anonymous=ssl.create_default_context(cafile=str(root/'ca.pem'));anonymous.minimum_version=ssl.TLSVersion.TLSv1_3
            missing=MutualTlsJsonTransport(endpoint,context=anonymous,server_certificate_sha256=pin,peer_ip='127.0.0.1')
            with self.assertRaises(CustodyDenied):self.client_for(missing).read(STREAM)
        finally:server.shutdown();server.server_close();thread.join(timeout=2)
    def test_insecure_context_denied(self):
        with self.assertRaises(CustodyDenied):MutualTlsJsonTransport('https://localhost/v1/checkpoint',context=ssl._create_unverified_context(),server_certificate_sha256='a'*64)
