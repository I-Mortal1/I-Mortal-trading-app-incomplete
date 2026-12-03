"""Public proof plus private input on real mTLS; SNP/anchors remain simulated."""
import hashlib,queue,socket,ssl,struct,threading,time,unittest
from unittest.mock import Mock,patch
import test_mailbox_tls as tls_fixture
import test_uniswap_enrollment_authority as root_fixture
import test_uniswap_credential_registry as registry_fixture
from imortal_custody.common import CustodyDenied,canonical,digest,strict_json
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.google_snp_channel import GoogleSnpChannelVerifier,google_snp_signed_client_channel
from imortal_custody.uniswap_input_factory import ProtectedUniswapInputFactory
from imortal_custody.uniswap_operator_receipt import validate_uniswap_operator_receipt
from imortal_custody.uniswap_operator_request import encode_uniswap_operator_attestation_request


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tls_fixture.Tests.setUpClass();root_fixture.Tests.setUpClass()
    def setUp(self):
        self.tls=tls_fixture.Tests();self.tls.setUp();self.addCleanup(self.tls.doCleanups)
        self.case=root_fixture.Tests();self.case.channel_key=self.tls.channel;self.case.setUp()
        self.addCleanup(self.case.tearDown)
        self.f=registry_fixture.Tests();self.f.setUp();self.addCleanup(self.f.tearDown)
        self.f.f.anchor.enroll('8'*64,dict(sequence=0,head=GENESIS));self.f.f.journal.close()
        self.f.f.journal=AuthorizationJournal(self.f.f.root/'factory-data',stream='8'*64,
                                             anchor=self.f.f.anchor,bootstrap=True)
        self.f.f.repo=AnchoredPrivateRecordRepository(journal=self.f.f.journal,codec=self.f.f.codec)
        self.f.registry=self.f.make_registry();self.f.reserve()
        self.case.scope=self.f.f.scope;self.case.request={**self.f.request,'enrollment_ref':self.f.args['enrollment_ref']}
        self.args=self.case.prepare();self.peer_allowed=True;self.result={}
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(5)
        self.addCleanup(listener.close)
        origin='https://operator.example.invalid:'+str(listener.getsockname()[1])
        self.channel=google_snp_signed_client_channel(verifier=self.case.verifier,
            release_authority=self.tls.authority,origin=origin,release_digest='7'*64)
        self.adapter=GoogleSnpChannelVerifier(verifier=self.case.verifier,
            release_authority=self.tls.authority,origin=origin,release_digest='7'*64)
        peer=hashlib.sha256(ssl.PEM_cert_to_DER_cert(self.tls.pem.decode())).hexdigest()
        outer=self
        class Peers:
            def is_current(_,fingerprint,subject,now):
                return outer.peer_allowed and fingerprint==peer and subject==outer.case.subject
        self.options=dict(context=self.tls.server_context,**self.args,records=self.f.f.repo,
                          registry_journal=self.f.journal,channel_adapter=self.adapter,peer_authority=Peers())
        self.go=threading.Event();bindings=queue.Queue()
        def client():
            tls=None;key=bytearray(b'synthetic-factory-api-only')
            try:
                raw=socket.create_connection(('127.0.0.1',listener.getsockname()[1]),timeout=5)
                tls=self.tls.context.wrap_socket(raw,server_hostname='operator.example.invalid');tls.settimeout(8)
                cert=tls.getpeercert(binary_form=True);binding=self.channel.challenge(cert);bindings.put(binding)
                if not self.go.wait(8):return
                def read(n):
                    value=bytearray()
                    while len(value)<n:
                        part=tls.recv(n-len(value))
                        if not part:raise EOFError()
                        value.extend(part)
                    return value
                def frame(limit):
                    size=struct.unpack('!I',read(4))[0]
                    if not 0<size<=limit:raise ValueError()
                    return bytes(read(size))
                if getattr(self,'send_preamble',False):
                    if hasattr(self,'preamble_override') or hasattr(self,'preamble_size'):
                        preamble=getattr(self,'preamble_override',dict(protocol='imortal-uniswap-attestation-request-v1',binding=binding))
                        body=canonical(preamble)
                        tls.sendall(struct.pack('!I',getattr(self,'preamble_size',len(body)))+body)
                    else:
                        tls.sendall(encode_uniswap_operator_attestation_request(binding))
                proof=strict_json(frame(4*1024*1024+1024))
                if set(proof)!={'protocol','token'} or proof['protocol']!='imortal-uniswap-attestation-response-v1':raise ValueError()
                self.channel.verify(binding,proof['token'],cert)
                self.result['proof_verified']=True
                header=dict(protocol='imortal-uniswap-input-v1',intent_ref=self.args['plan']['intent_ref'],
                    plan_digest=digest(self.args['plan']),binding_digest=digest(binding),api_key_bytes=len(key))
                body=canonical(header);tls.sendall(struct.pack('!I',len(body))+body);tls.sendall(key)
                self.result['input_sent']=True
                receipt=frame(4096)
                self.result['verified_completion_digest']=validate_uniswap_operator_receipt(
                    receipt,intent_ref=header['intent_ref'],binding_digest=header['binding_digest'],
                    plan_digest=header['plan_digest'])
                self.result['receipt']=strict_json(receipt)
            except (OSError,EOFError,ValueError,CustodyDenied):self.result['client_denied']=True
            finally:
                key[:]=b'\0'*len(key)
                if tls is not None:tls.close()
        self.thread=threading.Thread(target=client,daemon=True);self.thread.start()
        raw,_=listener.accept();raw.settimeout(5)
        self.connection=self.tls.server_context.wrap_socket(raw,server_side=True)
        self.binding=bindings.get(timeout=5)
        self.addCleanup(self.finish)
    def finish(self):
        self.go.set();self.connection.close();self.thread.join(timeout=10)
        self.assertFalse(self.thread.is_alive())
    def test_constructor_plan_copy_hook_never_runs(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return {}
        with self.assertRaises(CustodyDenied):self.factory(plan={'request':Poison()})
        self.assertEqual(touched,[])

    def factory(self,**changes):
        factory=ProtectedUniswapInputFactory(**{**self.options,**changes});self.addCleanup(factory.close)
        return factory
    def root_state(self):return self.case.journal.current(self.args['challenge']['request_id'])['state']
    def serve(self,factory,binding=None):
        started=time.monotonic();self.go.set()
        try:return factory.serve(connection=self.connection,binding=self.binding if binding is None else binding,
                                 remaining=lambda:30-(time.monotonic()-started))
        finally:
            self.connection.close();self.thread.join(timeout=10);self.assertFalse(self.thread.is_alive())
    def test_proof_verified_before_input_and_inactive_root_completion(self):
        result=self.serve(self.factory())
        self.assertTrue(self.result['proof_verified']);self.assertTrue(self.result['input_sent'])
        self.assertTrue(result['staged']);self.assertFalse(result['activated'])
        self.assertEqual(self.root_state(),'signed')
        self.assertEqual(self.f.journal.current(self.f.registry._slot('e'*64))['state'],'quote-reserved')
    def test_foreign_peer_denied_before_root_consumption(self):
        self.peer_allowed=False
        with self.assertRaises(CustodyDenied):self.serve(self.factory())
        self.assertEqual(self.root_state(),'issued');self.assertNotIn('input_sent',self.result)
    def test_binding_substitution_denied_before_root_consumption(self):
        with self.assertRaises(CustodyDenied):self.serve(self.factory(),{**self.binding,'release_digest':'0'*64})
        self.assertEqual(self.root_state(),'issued');self.assertNotIn('input_sent',self.result)
    def test_release_revocation_prevents_proof_and_secret_input(self):
        self.tls.status_transport.approved=False
        with self.assertRaises(CustodyDenied):self.serve(self.factory())
        self.assertEqual(self.root_state(),'uncertain');self.assertNotIn('input_sent',self.result)
    def test_callback_channel_and_reused_journal_rejected(self):
        for changed in (dict(channel_adapter=Mock()),dict(registry_journal=self.case.journal)):
            with self.assertRaises(CustodyDenied):self.factory(**changed)
        self.assertEqual(self.root_state(),'issued')
    def test_factory_profile_mutation_denied(self):
        factory=self.factory();factory.plan['intent_ref']='0'*64
        with self.assertRaises(CustodyDenied):self.serve(factory)
        self.assertEqual(self.root_state(),'issued')
    def test_bad_budget_cannot_consume_grant(self):
        factory=self.factory()
        for value in (True,0,-1,float('nan')):
            with self.assertRaises(CustodyDenied):factory.serve(connection=self.connection,binding=self.binding,remaining=lambda:value)
        self.assertEqual(self.root_state(),'issued')
    def test_assembly_failure_burns_root_and_sends_no_input(self):
        factory=self.factory()
        with patch('imortal_custody.uniswap_input_factory.ProtectedUniswapInputReceiver',side_effect=ValueError()):
            with self.assertRaises(CustodyDenied):self.serve(factory)
        self.assertEqual(self.root_state(),'uncertain');self.assertNotIn('input_sent',self.result)
    def test_completed_factory_cannot_serve_again(self):
        factory=self.factory();self.serve(factory)
        with self.assertRaises(CustodyDenied):
            factory.serve(connection=self.connection,binding=self.binding,remaining=lambda:30)
        self.assertEqual(self.root_state(),'signed')


if __name__=='__main__':unittest.main()
