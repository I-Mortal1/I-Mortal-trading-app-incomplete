"""Actual private socketpair mTLS; synthetic TLS keys in ephemeral memfd only."""
import ctypes,dataclasses,datetime,hashlib,os,resource,socket,ssl,struct,threading,time,unittest
from cryptography import x509
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from provider_authority import AdmissionTlsConnection,AdmissionDenied
from test_provider_authority import Fixture

ALPN='imortal-provider-admission/1'
LOCAL_BUDGET=object()
class TlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        cls.descriptors=[];now=datetime.datetime.now(datetime.timezone.utc)
        ca_key=ec.generate_private_key(ec.SECP256R1());name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'synthetic-admission-test-ca')])
        ca=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).sign(ca_key,hashes.SHA256())
        cls.ca=ca.public_bytes(serialization.Encoding.PEM).decode()
        def leaf(server):
            key=ec.generate_private_key(ec.SECP256R1());subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'authority.test' if server else 'synthetic-client')])
            builder=x509.CertificateBuilder().subject_name(subject).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),False)
            if server:builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName('authority.test')]),False)
            cert=builder.sign(ca_key,hashes.SHA256())
            memfd=ctypes.CDLL(None,use_errno=True).memfd_create;memfd.argtypes=[ctypes.c_char_p,ctypes.c_uint];memfd.restype=ctypes.c_int
            fd=memfd(b'synthetic-tls-fixture',1);assert fd>=0;os.fchmod(fd,0o600);cls.descriptors.append(fd)
            data=cert.public_bytes(serialization.Encoding.PEM)+key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
            view=memoryview(data)
            while view:
                n=os.write(fd,view);assert n>0;view=view[n:]
            return '/proc/self/fd/'+str(fd),hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest()
        cls.server_path,_=leaf(True);cls.client_path,cls.peer=leaf(False)
    @classmethod
    def tearDownClass(cls):
        for fd in cls.descriptors:os.close(fd)
    def setUp(self):
        self.f=Fixture();self.peer_calls=0;self.reject=0;self.tick=20.;self.tick_calls=0;self.tick_mode=None;self.error=False;self.peer_result=True
        def claim(*args):
            if self.f.claimed:return False
            self.f.claimed=True;return True
        self.authority=dataclasses.replace(self.f.authority,enrolled_clients=frozenset((self.peer,)),claim_challenge=claim)
        self.server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);self.server.minimum_version=ssl.TLSVersion.TLSv1_3;self.server.verify_mode=ssl.CERT_REQUIRED;self.server.num_tickets=0
        self.server.load_verify_locations(cadata=self.ca);self.server.load_cert_chain(self.server_path);self.server.set_alpn_protocols([ALPN])
        self.client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);self.client.minimum_version=ssl.TLSVersion.TLSv1_3;self.client.load_verify_locations(cadata=self.ca);self.client.load_cert_chain(self.client_path);self.client.set_alpn_protocols([ALPN])
        self.handler=self.make()
    def clock(self):
        self.tick_calls+=1
        if self.tick_mode=='elapsed' and self.peer_calls:self.tick=21.
        if self.tick_mode=='rollback' and self.peer_calls:self.tick=19.
        return self.tick
    def current(self,peer):
        self.assertEqual(peer,self.peer);self.peer_calls+=1
        if self.error:raise RuntimeError('SENSITIVE_TEST_SENTINEL')
        return False if self.peer_calls==self.reject else self.peer_result
    def make(self,**changes):
        args=dict(authority=self.authority,context=self.server,verify_peer=self.current,monotonic=self.clock,timeout_ms=250);args.update(changes)
        return AdmissionTlsConnection(**args)
    def exchange(self,data=None,delay=0,after_handshake=None,repeat=False,chunks=None,inherited_deadline=LOCAL_BUDGET):
        server,client=socket.socketpair();server.settimeout(2);client.settimeout(2);result=[]
        def serve():
            try:
                secure=self.server.wrap_socket(server,server_side=True)
                if after_handshake:after_handshake()
                result.append(self.handler.serve(secure) if inherited_deadline is LOCAL_BUDGET else self.handler.serve_before(secure,inherited_deadline))
                if repeat:
                    try:self.handler.serve(secure)
                    except AdmissionDenied:result.append('reuse-denied')
            except Exception as exc:result.append(exc)
            finally:self.finished_at=time.monotonic();server.close()
        thread=threading.Thread(target=serve,daemon=True);thread.start();response=b''
        try:
            with self.client.wrap_socket(client,server_hostname='authority.test') as secure:
                if delay:time.sleep(delay)
                if chunks is None:secure.sendall(struct.pack('>I',188)+self.f.packet if data is None else data)
                else:
                    for chunk,pause in chunks:
                        if pause:time.sleep(pause)
                        secure.sendall(chunk)
                while len(response)<100:
                    chunk=secure.recv(100-len(response))
                    if not chunk:break
                    response+=chunk
        except (OSError,ssl.SSLError):pass
        finally:client.close()
        thread.join(3);self.assertFalse(thread.is_alive(),'fixture server failed to retire')
        return response,result
    def denied(self,**kwargs):
        response,result=self.exchange(**kwargs);self.assertEqual(response,b'');self.assertTrue(any(isinstance(v,AdmissionDenied) for v in result))
        self.assertTrue(all('SENSITIVE_TEST_SENTINEL' not in str(v) for v in result))
    def test_valid_real_mtls(self):
        response,result=self.exchange();self.assertEqual(result,[True]);self.assertEqual(response[:4],struct.pack('>I',96));self.assertEqual(response[4:12],b'IMPA0001');self.assertEqual(self.f.signs,1)
    def test_second_frame_never_processed(self):
        frame=struct.pack('>I',188)+self.f.packet;response,result=self.exchange(data=frame+frame);self.assertEqual(len(response),100);self.assertEqual(self.f.signs,1)
    def test_handler_reuse_denied(self):response,result=self.exchange(repeat=True);self.assertEqual(len(response),100);self.assertEqual(result,[True,'reuse-denied'])
    def test_unknown_certificate_pin(self):self.authority=dataclasses.replace(self.authority,enrolled_clients=frozenset((b'x'*32,)));self.handler=self.make();self.denied();self.assertEqual(self.peer_calls,0)
    def test_current_denial(self):self.reject=1;self.denied();self.assertEqual(self.f.signs,0)
    def test_revoked_before_issuer(self):self.reject=2;self.denied();self.assertEqual(self.f.signs,0)
    def test_revoked_after_issuer(self):self.reject=3;self.denied();self.assertEqual(self.f.signs,1)
    def test_non_boolean_current_result(self):self.peer_result=1;self.denied();self.assertEqual(self.f.signs,0)
    def test_current_exception_redacted(self):self.error=True;self.denied()
    def test_wrong_frame_length(self):self.denied(data=struct.pack('>I',189)+self.f.packet);self.assertEqual(self.f.signs,0)
    def test_zero_frame_length(self):self.denied(data=bytes(4))
    def test_oversized_frame_length(self):self.denied(data=struct.pack('>I',2**32-1));self.assertEqual(self.f.signs,0)
    def test_short_header_times_out(self):self.denied(data=b'\0')
    def test_short_frame_times_out(self):self.denied(data=struct.pack('>I',188)+self.f.packet[:-1])
    def test_text_identity_header_denied(self):self.denied(data=b'X-Peer: '+self.peer.hex().encode())
    def test_bad_magic(self):self.denied(data=struct.pack('>I',188)+b'X'+self.f.packet[1:]);self.assertEqual(self.f.signs,0)
    def test_missing_alpn(self):self.client.set_alpn_protocols([]);self.denied();self.assertEqual(self.f.signs,0)
    def test_context_changed_after_handshake(self):self.denied(after_handshake=lambda:setattr(self.server,'verify_mode',ssl.CERT_NONE));self.assertEqual(self.f.signs,0)
    def test_deadline_expiry_in_current(self):self.tick_mode='elapsed';self.denied();self.assertEqual(self.f.signs,0)
    def test_clock_rollback(self):self.tick_mode='rollback';self.denied();self.assertEqual(self.f.signs,0)
    def test_nan_clock(self):self.tick=float('nan');self.denied();self.assertEqual(self.f.signs,0)
    def test_early_data_wait_expires(self):self.denied(delay=.35);self.assertEqual(self.f.signs,0)
    def test_missing_client_verification_config(self):
        self.server.verify_mode=ssl.CERT_NONE
        with self.assertRaises(AdmissionDenied):self.make()
    def test_tls12_config_rejected(self):
        self.server.minimum_version=ssl.TLSVersion.TLSv1_2
        with self.assertRaises(AdmissionDenied):self.make()
    def test_ticket_config_rejected(self):
        self.server.num_tickets=2
        with self.assertRaises(AdmissionDenied):self.make()
    def test_client_context_rejected(self):
        with self.assertRaises(AdmissionDenied):self.make(context=self.client)
    def test_missing_authorization_port(self):
        with self.assertRaises(AdmissionDenied):self.make(verify_peer=None)
    def test_timeout_out_of_range(self):
        for timeout in (True,249,15001):
            with self.assertRaises(AdmissionDenied):self.make(timeout_ms=timeout)
    def test_non_socket_denied_without_callback(self):
        with self.assertRaises(AdmissionDenied):self.handler.serve(None)
        self.assertEqual(self.peer_calls,0)
    def test_fragmented_frame(self):
        frame=struct.pack('>I',188)+self.f.packet
        response,result=self.exchange(chunks=[(frame[:1],0),(frame[1:7],0),(frame[7:],0)])
        self.assertEqual(len(response),100);self.assertEqual(result,[True])
    def test_total_deadline_bounds_drip_feed(self):
        self.handler=self.make(monotonic=time.monotonic)
        self.denied(chunks=[(struct.pack('>I',188),0),(self.f.packet[:90],.15),(self.f.packet[90:],.15)])
        self.assertEqual(self.f.signs,0)
    def test_missing_client_certificate_handshake_rejected(self):
        self.client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);self.client.load_verify_locations(cadata=self.ca);self.client.set_alpn_protocols([ALPN])
        response,result=self.exchange();self.assertEqual(response,b'');self.assertTrue(any(isinstance(v,ssl.SSLError) for v in result));self.assertEqual(self.f.signs,0)

    def test_inherited_deadline_success(self):
        response,result=self.exchange(inherited_deadline=20.1)
        self.assertEqual(len(response),100);self.assertEqual(result,[True]);self.assertEqual(self.f.signs,1)
    def test_invalid_inherited_deadlines_deny_and_close(self):
        for deadline in (None,True,float('nan'),float('inf'),-1,19.9,20.0,20.251):
            with self.subTest(deadline=deadline):
                self.handler=self.make();self.denied(inherited_deadline=deadline);self.assertEqual(self.f.signs,0)
    def test_inherited_deadline_bounds_blocking_request_read(self):
        self.handler=self.make(monotonic=time.monotonic,timeout_ms=1000);deadline=time.monotonic()+.2
        self.denied(delay=.5,inherited_deadline=deadline);self.assertEqual(self.f.signs,0)
        self.assertLessEqual(self.finished_at,deadline+.2)
    def test_unrepresentable_local_deadline_denies(self):
        self.handler=self.make(monotonic=lambda:1e308);self.denied();self.assertEqual(self.f.signs,0)
    def test_failed_inherited_attempt_cannot_switch_to_local_budget(self):
        self.denied(inherited_deadline=19.0);self.denied();self.assertEqual(self.f.signs,0)

if __name__=='__main__':unittest.main()
