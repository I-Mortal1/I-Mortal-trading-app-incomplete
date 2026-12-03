"""Real loopback TLS; software release signatures and MOCKED SNP hardware only."""
import datetime,json,socket,ssl,struct,tempfile,threading,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.x509.oid import NameOID
import test_google_snp_channel as channel_fixture
from test_release_status import fixture as release_fixture
from imortal_custody.common import CustodyDenied,canonical,digest,strict_json
from imortal_custody.google_snp_channel import google_snp_signed_client_channel
from imortal_custody.mailbox_tls import AttestedMailboxTlsClient

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):channel_fixture.Tests.setUpClass.__func__(cls)
    def setUp(self):
        channel_fixture.Tests.setUp(self)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.folder=Path(self.tmp.name)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'operator.example.invalid')]);now=datetime.datetime.now(datetime.timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.channel.public_key()).serial_number(23)
            .not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('operator.example.invalid')]),critical=False)
            .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(self.channel,hashes.SHA256()))
        self.pem=cert.public_bytes(serialization.Encoding.PEM)
        (self.folder/'cert.pem').write_bytes(self.pem)
        (self.folder/'key.pem').write_bytes(self.channel.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        self.server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);self.server_context.minimum_version=ssl.TLSVersion.TLSv1_3
        self.server_context.load_cert_chain(self.folder/'cert.pem',self.folder/'key.pem')
        self.server_context.load_verify_locations(cadata=self.pem.decode());self.server_context.verify_mode=ssl.CERT_REQUIRED
        self.context=ssl.create_default_context();self.context.minimum_version=ssl.TLSVersion.TLSv1_3
        self.context.load_verify_locations(cadata=self.pem.decode());self.context.load_cert_chain(self.folder/'cert.pem',self.folder/'key.pem')
        self.authority,self.status_transport,_=release_fixture(lambda:self.now)
        self.received=[];self.server_errors=[];self.threads=[];self.listeners=[]
        self.addCleanup(self.finish)
    def finish(self):
        for s in self.listeners:s.close()
        for t in self.threads:t.join(timeout=3)
    def start(self,mode='success'):
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(3);self.listeners.append(listener)
        port=listener.getsockname()[1]
        self.client=google_snp_signed_client_channel(verifier=self.vendor,release_authority=self.authority,
            origin='https://operator.example.invalid:'+str(port),release_digest='7'*64)
        client=AttestedMailboxTlsClient(context=self.context,channel=self.client,peer_ip='127.0.0.1')
        def serve():
            conn=None
            try:
                raw,_=listener.accept();raw.settimeout(3)
                conn=self.server_context.wrap_socket(raw,server_side=True)
                def receive(n):
                    data=b''
                    while len(data)<n:
                        p=conn.recv(n-len(data))
                        if not p:return None
                        data+=p
                    return data
                def frame(value):
                    raw=canonical(value);conn.sendall(struct.pack('!I',len(raw))+raw)
                def request():
                    prefix=receive(4)
                    return None if prefix is None else strict_json(receive(struct.unpack('!I',prefix)[0]))
                first=request();self.received.append(first)
                if mode=='oversize':conn.sendall(struct.pack('!I',4*1024*1024+1025));return
                if mode=='close':return
                if mode=='bad-frame':
                    data=b'{"protocol":"one","protocol":"two"}';conn.sendall(struct.pack('!I',len(data))+data);return
                token=channel_fixture.Tests.make_token(self,first['binding'])
                if mode=='bad-proof':token['workload_proof']['channel_signature_b64']='AA'
                if mode=='revoke':self.status_transport.approved=False
                frame(dict(protocol='imortal-mailbox-attestation-response-v1',token=token))
                header=request()
                if header is None:return
                self.received.append(header)
                secret=receive(header['password_bytes']);self.received.append(secret)
                if mode=='lost-ack':return
                receipt=dict(protocol='imortal-mailbox-input-received-v1',intent_ref=header['intent_ref'],binding_digest=header['binding_digest'])
                if mode=='wrong-ack':receipt['intent_ref']='f'*64
                frame(receipt)
            except Exception as e:self.server_errors.append(type(e).__name__)
            finally:
                if conn:conn.close()
        t=threading.Thread(target=serve,daemon=True);t.start();self.threads.append(t)
        return client
    def submit(self,client):
        password=bytearray(b'synthetic-mailbox-password')
        try:return client.submit(intent_ref='a'*64,password=password)
        finally:self.assertEqual(password,bytearray(len(password)))
    def test_real_same_tls_connection_verifies_before_secret(self):
        client=self.start();result=self.submit(client);self.threads[-1].join(3)
        self.assertEqual(result['protocol'],'imortal-mailbox-input-received-v1')
        self.assertEqual(self.received[2],b'synthetic-mailbox-password')
        self.assertEqual(self.received[1]['binding_digest'],digest(self.received[0]['binding']))
        self.assertEqual(len(self.status_transport.requests),3);self.assertEqual(self.server_errors,[])
        self.assertEqual(self.client.pending,{})
    def test_invalid_proof_sends_no_secret(self):
        client=self.start('bad-proof')
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.threads[-1].join(3);self.assertEqual(len(self.received),1)
    def test_revoked_release_sends_no_secret(self):
        client=self.start('revoke')
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.threads[-1].join(3);self.assertEqual(len(self.received),1)
    def test_oversized_proof_denied_and_challenge_removed(self):
        client=self.start('oversize')
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.assertEqual(self.client.pending,{})
    def test_connection_close_does_not_retry(self):
        client=self.start('close')
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.assertEqual(len(self.received),1)
    def test_wrong_ack_is_uncertain_not_enrollment(self):
        client=self.start('wrong-ack')
        with self.assertRaises(CustodyDenied):self.submit(client)
    def test_lost_ack_does_not_retry_after_secret_sent(self):
        client=self.start('lost-ack')
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.threads[-1].join(3);self.assertEqual(len(self.received),3)
    def test_context_downgrade_denied_before_connection(self):
        client=self.start();self.context.check_hostname=False
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.assertEqual(self.received,[])
    def test_rebound_channel_denied(self):
        client=self.start();client.channel.origin='https://attacker.invalid'
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.assertEqual(self.received,[])
    def test_invalid_password_and_intent_wiped(self):
        client=self.start()
        for value in (bytearray(),bytearray(b'x\0y'),bytearray(513)):
            with self.assertRaises(CustodyDenied):client.submit(intent_ref='a'*64,password=value)
            self.assertEqual(value,bytearray(len(value)))
        value=bytearray(b'synthetic')
        with self.assertRaises(CustodyDenied):client.submit(intent_ref='wrong',password=value)
        self.assertEqual(value,bytearray(len(value)))
    def test_dns_literal_or_unspecified_address_not_allowed(self):
        client=self.start()
        for ip in ('operator.example.invalid','0.0.0.0','224.0.0.1','::%eth0'):
            with self.assertRaises(CustodyDenied):AttestedMailboxTlsClient(context=self.context,channel=self.client,peer_ip=ip)
    def test_existing_active_submission_denies_without_touching_connection(self):
        client=self.start();client._lock.acquire()
        try:
            with self.assertRaises(CustodyDenied):self.submit(client)
        finally:client._lock.release()
        self.assertEqual(self.received,[])
    def test_untrusted_server_ca_fails_actual_handshake(self):
        self.context=ssl.create_default_context();self.context.minimum_version=ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(self.folder/'cert.pem',self.folder/'key.pem')
        client=self.start()
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.threads[-1].join(3);self.assertEqual(self.received,[])
    def test_expiry_after_proof_denies_before_input_header(self):
        from imortal_custody.client_channel import AttestedChannelVerifier
        original=AttestedChannelVerifier.verify
        def expired(instance,*args):
            result=original(instance,*args);self.now+=60;return result
        with patch.object(AttestedChannelVerifier,'verify',expired):
            client=self.start()
            with self.assertRaises(CustodyDenied):self.submit(client)
        self.threads[-1].join(3);self.assertEqual(len(self.received),1)
    def test_duplicate_json_proof_is_denied(self):
        client=self.start('bad-frame')
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.assertEqual(len(self.received),1)
    def test_wrong_server_trust_denies_before_attestation(self):
        client=self.start();client.context=ssl.create_default_context()
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.assertEqual(self.received,[])

if __name__=='__main__':unittest.main()
