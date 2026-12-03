"""Real TLS and signed root/workload fixtures; hardware and peers simulated."""
import hashlib,socket,struct,threading,unittest
from unittest.mock import Mock,patch
import test_mailbox_tls as tls_fixture
import test_google_snp_channel as channel_fixture
import test_titan_composition as root_fixture
from test_release_status import fixture as release_fixture
from imortal_custody.common import CustodyDenied,canonical,strict_json
from imortal_custody.google_snp_channel import google_snp_signed_client_channel
from imortal_custody.mailbox_tls import AttestedMailboxTlsClient
from imortal_custody.mailbox_receiver import ProtectedMailboxInputReceiver
from imortal_custody.titan_authority import ProtectedTitanRootAuthorization
from imortal_custody.titan_inputs import ProtectedTitanMailboxInputs

class Tests(unittest.TestCase):
    finish=tls_fixture.Tests.finish
    @classmethod
    def setUpClass(cls):
        tls_fixture.Tests.setUpClass.__func__(cls);root_fixture.Tests.setUpClass()
    def setUp(self):
        tls_fixture.Tests.setUp(self)
        self.result={};self.peer_allowed=True;self.captured=[]
    def start(self,mode='complete'):
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(4);self.listeners.append(listener)
        origin='https://operator.example.invalid:'+str(listener.getsockname()[1])
        self.client=google_snp_signed_client_channel(verifier=self.vendor,release_authority=self.authority,origin=origin,release_digest='7'*64)
        client=AttestedMailboxTlsClient(context=self.context,channel=self.client,peer_ip='127.0.0.1')
        def serve():
            conn=receiver=inputs=case=None
            try:
                raw,_=listener.accept();raw.settimeout(4);conn=self.server_context.wrap_socket(raw,server_side=True)
                def read(n):
                    data=b''
                    while len(data)<n:
                        part=conn.recv(n-len(data))
                        if not part:raise EOFError()
                        data+=part
                    return data
                first=strict_json(read(struct.unpack('!I',read(4))[0]));binding=first['binding']
                token=channel_fixture.Tests.make_token(self,binding)
                data=canonical(dict(protocol='imortal-mailbox-attestation-response-v1',token=token));conn.sendall(struct.pack('!I',len(data))+data)
                case=root_fixture.Tests('test_enroll_send_and_global_quota');case.channel_key=self.channel;case.setUp()
                auth=ProtectedTitanRootAuthorization(**case.prepare('enroll',intent_ref='b'*64 if mode=='wrong-intent' else 'a'*64))
                inputs=ProtectedTitanMailboxInputs(clock=lambda:case.now)
                peer=hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest();outer=self
                class Peers:
                    def is_current(_,fingerprint,subject,now):return outer.peer_allowed and fingerprint==peer and subject==case.operator_subject
                peers=Peers()
                if mode=='foreign-peer':self.peer_allowed=False
                if mode=='wrong-binding':binding={**binding,'nonce':'f'*64}
                original=inputs.stage
                def stage(**kw):
                    ref=original(**kw);self.captured.append(inputs._entries[ref]['password'])
                    if mode=='revoke-stage':self.peer_allowed=False
                    return ref
                with patch.object(inputs,'stage',stage):
                    receiver=ProtectedMailboxInputReceiver(context=self.server_context,authority=Mock() if mode=='fake-authority' else auth,
                        inputs=inputs,peer_authority=peers,origin=origin,release_digest='7'*64)
                    if mode=='wrong-thread':
                        errors=[]
                        def cross_thread():
                            for action in (receiver.close,lambda:receiver.complete(composition=Mock()),lambda:receiver.receive(connection=conn,binding=binding)):
                                try:action()
                                except CustodyDenied:errors.append(True)
                        t=threading.Thread(target=cross_thread);t.start();t.join();self.result['wrong_thread_denied']=errors==[True,True,True]
                    receipt=receiver.receive(connection=conn,binding=binding);self.result['receipt']=receipt
                    if mode=='replay':receiver.receive(connection=conn,binding=binding)
                    if mode not in ('stage-only','replay'):
                        composition=Mock() if mode=='fake-composition' else case.build(authority=auth)
                        if mode=='composition-fault':
                            def fail(**kwargs):raise OSError('synthetic composition failure')
                            composition.enroll_input=fail
                        self.result['completion']=receiver.complete(composition=composition)
            except Exception as e:
                self.result['error']=type(e).__name__
                self.result['pending_on_failure']=bool(inputs._entries) if inputs is not None else False
            finally:
                if receiver is not None:receiver.close()
                if case is not None:
                    try:self.result['root_state']=case.journal.current(case.challenge['request_id'])['state']
                    except Exception:pass
                if inputs is not None:inputs.close()
                if conn is not None:conn.close()
                if case is not None:case.tearDown();case.doCleanups()
        t=threading.Thread(target=serve,daemon=True);t.start();self.threads.append(t)
        return client
    def run_case(self,mode):
        client=self.start(mode);password=bytearray(b'synthetic-receiver-password')
        try:
            self.result['client_receipt']=client.submit(intent_ref='a'*64,password=password)
        except CustodyDenied:self.result['client_denied']=True
        self.assertFalse(any(password));self.threads[-1].join(timeout=15)
        self.assertFalse(self.threads[-1].is_alive())
        for buffer in self.captured:self.assertFalse(any(buffer))
    def test_full_root_completed_admission(self):
        self.run_case('complete')
        self.assertNotIn('error',self.result)
        self.assertIs(self.result['completion']['enrollment_admitted'],True)
        self.assertEqual(self.result['root_state'],'signed')
        self.assertEqual(set(self.result['receipt']),{'protocol','intent_ref','binding_digest'})
    def test_input_receipt_does_not_complete_root(self):
        self.run_case('stage-only');self.assertIn('client_receipt',self.result)
        self.assertNotIn('completion',self.result);self.assertEqual(self.result['root_state'],'uncertain')
    def test_foreign_peer_cannot_stage(self):
        self.run_case('foreign-peer');self.assertEqual(self.captured,[])
        self.assertEqual(self.result.get('error'),'CustodyDenied')
    def test_peer_revoked_after_stage_discards_buffer(self):
        self.run_case('revoke-stage');self.assertEqual(len(self.captured),1)
        self.assertEqual(self.result['root_state'],'uncertain');self.assertNotIn('completion',self.result)
    def test_wrong_root_intent_cannot_stage(self):
        self.run_case('wrong-intent');self.assertEqual(self.captured,[])
        self.assertEqual(self.result.get('error'),'CustodyDenied')
    def test_wrong_connection_binding_cannot_stage(self):
        self.run_case('wrong-binding');self.assertEqual(self.captured,[])
        self.assertEqual(self.result.get('error'),'CustodyDenied')
    def test_fake_composition_cannot_complete_or_retain_input(self):
        self.run_case('fake-composition');self.assertEqual(self.result['root_state'],'uncertain')
        self.assertNotIn('completion',self.result)
    def test_root_context_stays_on_own_worker_thread(self):
        self.run_case('wrong-thread');self.assertTrue(self.result['wrong_thread_denied'])
        self.assertIs(self.result['completion']['enrollment_admitted'],True)
    def test_second_receive_is_denied_and_closes_uncompleted_root(self):
        self.run_case('replay');self.assertEqual(len(self.captured),1)
        self.assertEqual(self.result.get('error'),'CustodyDenied');self.assertEqual(self.result['root_state'],'uncertain')
    def test_composition_fault_immediately_discards_pending_input(self):
        self.run_case('composition-fault')
        self.assertEqual(self.result.get('error'),'CustodyDenied')
        self.assertIs(self.result['pending_on_failure'],False)
    def test_callback_is_not_typed_root_authority(self):
        self.run_case('fake-authority');self.assertEqual(self.captured,[])
        self.assertEqual(self.result.get('error'),'CustodyDenied')

if __name__=='__main__':unittest.main()
