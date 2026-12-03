"""Real loopback TLS; software signatures, simulated SNP/peer/record authority."""
import hashlib,socket,ssl,struct,threading,unittest
from unittest.mock import patch
import test_mailbox_tls as tls_fixture
import test_uniswap_enrollment_authority as root_fixture
import test_uniswap_credential_registry as registry_fixture
from imortal_custody.common import CustodyDenied,canonical,digest,strict_json
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.uniswap_enrollment import ProtectedUniswapCredentialStager
from imortal_custody.uniswap_enrollment_authority import ProtectedUniswapEnrollmentAuthorization
from imortal_custody.uniswap_input_receiver import ProtectedUniswapInputReceiver


class Tests(unittest.TestCase):
    finish=tls_fixture.Tests.finish
    @classmethod
    def setUpClass(cls):
        tls_fixture.Tests.setUpClass.__func__(cls);root_fixture.Tests.setUpClass()
    def setUp(self):
        tls_fixture.Tests.setUp(self)
        self.result={};self.captured=[];self.allowed=True
    def run_case(self,mode='success'):
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(5)
        self.listeners.append(listener);origin='https://operator.example.invalid:'+str(listener.getsockname()[1])
        ready=threading.Event();metadata={}
        if mode=='keylog':self.server_context.keylog_filename=str(self.folder/'synthetic-test-keylog.txt')
        if mode=='weak-context':self.server_context.minimum_version=ssl.TLSVersion.TLSv1_2
        def serve():
            conn=case=f=receiver=auth=None
            try:
                raw,_=listener.accept();raw.settimeout(5)
                conn=self.server_context.wrap_socket(raw,server_side=True)
                case=root_fixture.Tests();case.channel_key=self.channel;case.setUp()
                f=registry_fixture.Tests();f.setUp()
                f.f.anchor.enroll('8'*64,dict(sequence=0,head=GENESIS));f.f.journal.close()
                f.f.journal=AuthorizationJournal(f.f.root/'input-data',stream='8'*64,anchor=f.f.anchor,bootstrap=True)
                f.f.repo=AnchoredPrivateRecordRepository(journal=f.f.journal,codec=f.f.codec)
                f.registry=f.make_registry();f.reserve()
                case.scope=f.f.scope;case.request={**f.request,'enrollment_ref':f.args['enrollment_ref']}
                auth=ProtectedUniswapEnrollmentAuthorization(**case.prepare())
                f.authority=auth;registry=f.make_registry()
                stager=ProtectedUniswapCredentialStager(records=f.f.repo,registry=registry)
                expected_peer=hashlib.sha256(ssl.PEM_cert_to_DER_cert(self.pem.decode())).hexdigest()
                class Peers:
                    def is_current(_,fingerprint,subject,now):
                        if mode=='truthy-peer':return 1
                        return (self.allowed and mode!='foreign-peer' and fingerprint==expected_peer
                                and subject==case.subject)
                binding=dict(protocol='imortal-attested-channel-v1',origin=origin,policy_digest=case.verifier.policy,
                    workload_digest=case.verifier.image,release_digest='7'*64,
                    channel_spki_digest=case.verifier.channel,nonce='6'*64)
                metadata.update(binding=binding,plan=auth._plan_hash,intent=auth._plan['intent_ref'])
                original=ProtectedUniswapEnrollmentAuthorization.stage_input
                def stage(service,**kwargs):
                    self.captured.append(kwargs['api_key'])
                    result=original(service,**kwargs)
                    if mode=='revoke-after-storage':self.allowed=False
                    return result
                with patch.object(ProtectedUniswapEnrollmentAuthorization,'stage_input',stage):
                    receiver=ProtectedUniswapInputReceiver(context=self.server_context,authority=auth,stager=stager,
                        peer_authority=Peers(),origin=origin,release_digest='7'*64)
                    ready.set()
                    server_binding={**binding,'release_digest':'0'*64} if mode=='wrong-server-binding' else binding
                    self.result['receipt']=receiver.receive(connection=conn,binding=server_binding)
                    if mode=='replay':receiver.receive(connection=conn,binding=binding)
            except Exception as error:self.result['error']=type(error).__name__
            finally:
                ready.set()
                if receiver is not None:receiver.close()
                elif auth is not None:auth.abort()
                if case is not None and auth is not None:
                    self.result['root_state']=case.journal.current(auth._operation['request_id'])['state']
                if f is not None:
                    event=f.journal.current(f.registry._slot('e'*64))
                    self.result['registry_state']=event['state'] if event else None
                    f.tearDown()
                if case is not None:case.tearDown();case.doCleanups()
                if conn is not None:conn.close()
        worker=threading.Thread(target=serve,daemon=True);worker.start();self.threads.append(worker)
        key=bytearray(b'synthetic-receiver-api-only');client=None
        try:
            raw=socket.create_connection(('127.0.0.1',listener.getsockname()[1]),timeout=5)
            client=self.context.wrap_socket(raw,server_hostname='operator.example.invalid');client.settimeout(8)
            self.assertTrue(ready.wait(8))
            if mode in ('keylog','weak-context'):return
            header=dict(protocol='imortal-uniswap-input-v1',intent_ref=metadata['intent'],
                plan_digest=metadata['plan'],binding_digest=digest(metadata['binding']),api_key_bytes=len(key))
            if mode=='wrong-intent':header['intent_ref']='0'*64
            if mode=='wrong-plan':header['plan_digest']='0'*64
            if mode=='wrong-binding':header['binding_digest']='0'*64
            if mode=='oversized-key':header['api_key_bytes']=4097
            if mode=='boolean-key':header['api_key_bytes']=True
            if mode=='extra-field':header['approved']=True
            if mode=='invalid-key':key[:]=b'bad\nheader';header['api_key_bytes']=len(key)
            encoded=canonical(header)
            if mode=='duplicate-header':encoded=encoded[:-1]+b',"protocol":"duplicate"}'
            if mode=='oversized-frame':client.sendall(struct.pack('!I',4097))
            else:
                client.sendall(struct.pack('!I',len(encoded))+encoded)
                if mode=='truncated-key':client.sendall(key[:2]);client.close();client=None
                else:client.sendall(key)
            if client is not None:
                def read(n):
                    data=bytearray()
                    while len(data)<n:
                        chunk=client.recv(n-len(data))
                        if not chunk:raise EOFError()
                        data.extend(chunk)
                    return data
                length=struct.unpack('!I',read(4))[0];self.assertLessEqual(length,4096)
                self.result['client_receipt']=strict_json(read(length))
        except (OSError,EOFError,ssl.SSLError):self.result['client_denied']=True
        finally:
            key[:]=b'\0'*len(key)
            if client is not None:client.close()
            worker.join(timeout=10);self.assertFalse(worker.is_alive())
            for value in self.captured:self.assertFalse(any(value))
    def test_tls_staging_completes_root_without_publication(self):
        self.run_case()
        self.assertNotIn('error',self.result)
        self.assertEqual(self.result['root_state'],'signed');self.assertEqual(self.result['registry_state'],'quote-reserved')
        receipt=self.result['client_receipt'];self.assertTrue(receipt['staged']);self.assertFalse(receipt['activated'])
        self.assertEqual(set(receipt),{'protocol','intent_ref','binding_digest','plan_digest',
                                      'completion_digest','staged','activated'})
        self.assertEqual(len(self.captured),1)
    def test_bad_peer_or_binding_never_hands_secret_to_stager(self):
        for mode in ('foreign-peer','truthy-peer','wrong-server-binding','wrong-intent','wrong-plan','wrong-binding'):
            with self.subTest(mode=mode):
                self.captured=[];self.result={};self.run_case(mode)
                self.assertEqual(self.captured,[]);self.assertEqual(self.result.get('error'),'CustodyDenied')
    def test_invalid_frames_cannot_stage(self):
        for mode in ('oversized-frame','oversized-key','boolean-key','extra-field','duplicate-header','truncated-key'):
            with self.subTest(mode=mode):
                self.captured=[];self.result={};self.run_case(mode)
                self.assertEqual(self.captured,[]);self.assertEqual(self.result.get('error'),'CustodyDenied')
    def test_invalid_key_is_wiped_and_not_completed(self):
        self.run_case('invalid-key')
        self.assertEqual(self.result.get('error'),'CustodyDenied');self.assertEqual(self.result['root_state'],'uncertain')
        self.assertEqual(len(self.captured),1)
    def test_revocation_after_storage_suppresses_receipt(self):
        self.run_case('revoke-after-storage')
        self.assertNotIn('client_receipt',self.result);self.assertEqual(self.result.get('error'),'CustodyDenied')
        self.assertEqual(self.result['registry_state'],'quote-reserved')
    def test_receiver_is_one_use(self):
        self.run_case('replay')
        self.assertEqual(len(self.captured),1);self.assertEqual(self.result.get('error'),'CustodyDenied')
    def test_key_logging_and_weak_tls_configuration_denied(self):
        for mode in ('weak-context','keylog'):
            with self.subTest(mode=mode):
                self.captured=[];self.result={};self.run_case(mode)
                self.assertEqual(self.captured,[]);self.assertEqual(self.result.get('error'),'CustodyDenied')
                self.server_context.minimum_version=ssl.TLSVersion.TLSv1_3
                self.server_context.keylog_filename=None


if __name__=='__main__':unittest.main()
