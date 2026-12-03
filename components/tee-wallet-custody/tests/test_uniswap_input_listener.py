"""Real private loopback server, proofs and input; all production authorities simulated."""
from contextlib import contextmanager,redirect_stderr
import hashlib,io,socket,ssl,struct,threading,time,unittest
import test_mailbox_tls as tls_fixture
import test_uniswap_enrollment_authority as root_fixture
import test_uniswap_credential_registry as record_fixture
from imortal_custody.common import CustodyDenied,canonical,digest,strict_json
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.google_snp_channel import GoogleSnpChannelVerifier,google_snp_signed_client_channel
from imortal_custody.uniswap_input_factory import ProtectedUniswapInputFactory
from imortal_custody.uniswap_input_listener import uniswap_input_server
from imortal_custody.uniswap_operator_receipt import validate_uniswap_operator_receipt
from imortal_custody.uniswap_operator_request import encode_uniswap_operator_attestation_request


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):tls_fixture.Tests.setUpClass();root_fixture.Tests.setUpClass()
    def setUp(self):
        self.tls=tls_fixture.Tests();self.tls.setUp();self.addCleanup(self.tls.doCleanups)
        self.client_case=root_fixture.Tests();self.client_case.channel_key=self.tls.channel
        self.client_case.setUp();self.addCleanup(self.client_case.tearDown)
        self.selected=0;self.result={};self.mode='success';self.done=threading.Event()
        @contextmanager
        def select(**kwargs):
            self.selected+=1
            if self.mode=='provider-error':raise RuntimeError('synthetic-private-provider-diagnostic')
            if self.mode=='fake-work':yield object();return
            case=f=factory=None
            try:
                case=root_fixture.Tests();case.channel_key=self.tls.channel;case.setUp()
                f=record_fixture.Tests();f.setUp()
                f.f.anchor.enroll('8'*64,dict(sequence=0,head=GENESIS));f.f.journal.close()
                f.f.journal=AuthorizationJournal(f.f.root/'listener-data',stream='8'*64,anchor=f.f.anchor,bootstrap=True)
                f.f.repo=AnchoredPrivateRecordRepository(journal=f.f.journal,codec=f.f.codec)
                f.registry=f.make_registry();f.reserve()
                case.scope=f.f.scope;case.request={**f.request,'enrollment_ref':f.args['enrollment_ref']}
                args=case.prepare();peer=hashlib.sha256(ssl.PEM_cert_to_DER_cert(self.tls.pem.decode())).hexdigest()
                class Peers:
                    def is_current(_,fingerprint,subject,now):return fingerprint==peer and subject==case.subject
                self.result.update(intent=args['plan']['intent_ref'],plan=digest(args['plan']))
                adapter=GoogleSnpChannelVerifier(verifier=case.verifier,release_authority=self.tls.authority,
                                                  origin=self.origin,release_digest='7'*64)
                factory=ProtectedUniswapInputFactory(context=self.tls.server_context,**args,records=f.f.repo,
                    registry_journal=f.journal,channel_adapter=adapter,peer_authority=Peers())
                yield factory
                self.result['root_state']=case.journal.current(args['challenge']['request_id'])['state']
                self.result['registry_state']=f.journal.current(f.registry._slot('e'*64))['state']
            finally:
                if factory is not None:factory.close()
                if f is not None:f.tearDown()
                if case is not None:case.tearDown()
                self.done.set()
        self.select=select
        self.server=uniswap_input_server(('127.0.0.1',0),context=self.tls.server_context,
                                         request_factory=select,max_connections=1)
        self.origin='https://operator.example.invalid:'+str(self.server.server_address[1])
        self.thread=threading.Thread(target=lambda:self.server.serve_forever(poll_interval=.01),daemon=True)
        self.thread.start();self.addCleanup(self.stop)
    def stop(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive());self.idle()
    def idle(self):
        stop=time.monotonic()+5
        while time.monotonic()<stop:
            if self.server._slots.acquire(blocking=False):self.server._slots.release();return
            threading.Event().wait(.01)
        self.fail('Listener worker retained its slot')
    def exchange(self,mode='success'):
        self.mode=mode;client=None;key=bytearray(b'synthetic-listener-api-only')
        channel=google_snp_signed_client_channel(verifier=self.client_case.verifier,
            release_authority=self.tls.authority,origin=self.origin,release_digest='7'*64)
        try:
            raw=socket.create_connection(self.server.server_address,timeout=5)
            client=self.tls.context.wrap_socket(raw,server_hostname='operator.example.invalid');client.settimeout(8)
            cert=client.getpeercert(binary_form=True);binding=channel.challenge(cert)
            first=dict(protocol='imortal-uniswap-attestation-request-v1',binding=binding)
            if mode=='extra-field':first['plan']={'approved':True}
            if mode=='bad-binding':binding['nonce']='invalid'
            data=canonical(first)
            if mode=='duplicate-field':data=data[:-1]+b',"protocol":"duplicate"}'
            if mode=='success':client.sendall(encode_uniswap_operator_attestation_request(binding))
            elif mode=='oversize':client.sendall(struct.pack('!I',4097))
            else:client.sendall(struct.pack('!I',len(data))+data)
            def read(n):
                value=bytearray()
                while len(value)<n:
                    part=client.recv(n-len(value))
                    if not part:raise EOFError()
                    value.extend(part)
                return value
            def frame(limit):
                size=struct.unpack('!I',read(4))[0]
                if not 0<size<=limit:raise ValueError()
                return bytes(read(size))
            proof=strict_json(frame(4*1024*1024+1024))
            self.assertEqual(proof['protocol'],'imortal-uniswap-attestation-response-v1')
            channel.verify(binding,proof['token'],cert);self.result['proof_verified']=True
            header=dict(protocol='imortal-uniswap-input-v1',intent_ref=self.result['intent'],plan_digest=self.result['plan'],
                        binding_digest=digest(binding),api_key_bytes=len(key))
            data=canonical(header);client.sendall(struct.pack('!I',len(data))+data);client.sendall(key)
            self.result['input_sent']=True
            receipt=frame(4096)
            self.result['verified_completion_digest']=validate_uniswap_operator_receipt(
                receipt,intent_ref=header['intent_ref'],binding_digest=header['binding_digest'],
                plan_digest=header['plan_digest'])
            self.result['receipt']=strict_json(receipt)
        except (OSError,EOFError,ValueError,CustodyDenied):self.result['client_denied']=True
        finally:
            key[:]=b'\0'*len(key)
            if client is not None:client.close()
            self.idle()
    def test_whole_listener_proof_input_and_inactive_completion(self):
        self.exchange();self.assertTrue(self.result['proof_verified']);self.assertTrue(self.result['input_sent'])
        self.assertEqual(self.result['root_state'],'signed');self.assertEqual(self.result['registry_state'],'quote-reserved')
        self.assertFalse(self.result['receipt']['activated'])
        self.assertEqual(self.result['verified_completion_digest'],self.result['receipt']['completion_digest'])
    def test_invalid_public_frames_never_invoke_plan_selector(self):
        for mode in ('oversize','extra-field','duplicate-field','bad-binding'):
            with self.subTest(mode=mode):
                self.exchange(mode);self.assertEqual(self.selected,0);self.assertNotIn('input_sent',self.result)
    def test_fake_factory_yield_is_denied(self):
        self.exchange('fake-work');self.assertEqual(self.selected,1);self.assertNotIn('input_sent',self.result)
    def test_revoked_release_cannot_enable_input(self):
        self.tls.status_transport.approved=False;self.exchange()
        self.assertNotIn('input_sent',self.result);self.assertEqual(self.selected,1)
    def test_capacity_rejection_does_not_create_worker_or_select_plan(self):
        self.assertTrue(self.server._slots.acquire(blocking=False))
        try:
            raw=socket.create_connection(self.server.server_address,timeout=5);raw.settimeout(5)
            self.assertEqual(raw.recv(1),b'');raw.close();self.assertEqual(self.selected,0)
        finally:self.server._slots.release()
    def test_unsafe_bindings_and_capacity_rejected(self):
        for address,capacity in ((('0.0.0.0',0),1),(('8.8.8.8',0),1),(('169.254.1.2',0),1),
                                 (('127.0.0.1',0),True),(('127.0.0.1',0),17)):
            with self.subTest(address=address,capacity=capacity),self.assertRaises(CustodyDenied):
                uniswap_input_server(address,context=self.tls.server_context,request_factory=self.select,max_connections=capacity)
    def test_key_logging_configuration_denied_before_binding(self):
        self.tls.server_context.keylog_filename=str(self.tls.folder/'synthetic-listener-keylog.txt')
        try:
            with self.assertRaises(CustodyDenied):
                uniswap_input_server(('127.0.0.1',0),context=self.tls.server_context,request_factory=self.select)
        finally:self.tls.server_context.keylog_filename=None
    def test_provider_diagnostics_are_not_printed(self):
        output=io.StringIO()
        with redirect_stderr(output):self.exchange('provider-error')
        self.assertNotIn('synthetic-private-provider-diagnostic',output.getvalue())
        self.assertNotIn('input_sent',self.result)


if __name__=='__main__':unittest.main()
