"""Actual mTLS and credential-bearing IPC; TPM/SNP/admission use software fixtures.

The IPC proxy is a test fixture, never a production TLS transport implementation.
Its session-exporter metadata is synthetic; real Go TPM worker acceptance remains
a separate requirement. No production API key is used.
"""
import hashlib,os,socket,struct,sys,threading,unittest
from unittest.mock import patch
import test_uniswap_input_factory as factory_fixture
from test_release_status import fixture as release_fixture
from imortal_custody.common import CustodyDenied,digest,canonical,strict_json
from imortal_custody.native_tls_handoff import NativeTlsHandoff,HEADER
from imortal_custody.native_uniswap_admission import SignedNativeUniswapAdmission
from imortal_custody.native_uniswap_factory import ProtectedNativeUniswapInputFactory
from imortal_custody.uniswap_enrollment_authority import ProtectedUniswapEnrollmentAuthorization

@unittest.skipUnless(sys.platform=='linux' and os.geteuid()!=0,'requires non-root Linux credential-bearing IPC')
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):factory_fixture.Tests.setUpClass()
    def setUp(self):
        self.case=factory_fixture.Tests('test_proof_verified_before_input_and_inactive_root_completion')
        self.case.setUp();self.addCleanup(self.case.doCleanups)
        self.calls=[];self.key_buffers=[];self.channel_allowed=True;self.drop_ack=False;self.corrupt_header=False
        self.a,self.b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        for s in (self.a,self.b):s.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);s.settimeout(8)
        self.info=bytearray(234);struct.pack_into('!H',self.info,0,0x0304);self.info[2]=2
        self.info[8:40]=bytes.fromhex(self.case.case.verifier.channel)
        self.info[40:74]=b'\x00\x0b'+b'N'*32;self.info[74:106]=b'P'*32
        self.info[106:138]=b'W'*32;self.info[138:170]=b'B'*32
        self.info[170:202]=hashlib.sha256(self.case.connection.getpeercert(binary_form=True)).digest()
        self.info[202:234]=b'S'*32
        def proxy():
            try:
                while True:
                    wire=self.b.recv(52+65536+1)
                    if not wire:return
                    magic,version,op,status,reserved,sequence,size,grant=HEADER.unpack_from(wire)
                    self.calls.append(op)
                    if op==1:body=bytes(self.info)
                    elif op==2:
                        body=self.case.connection.recv(struct.unpack('!I',wire[52:])[0])
                        if self.corrupt_header and body.startswith(b'{'):
                            header=strict_json(body);header['binding_digest']='0'*64
                            changed=canonical(header)
                            if len(changed)!=len(body):raise ValueError()
                            body=changed
                    elif op==3:
                        if self.drop_ack and self.case.result.get('input_sent'):return
                        self.case.connection.sendall(wire[52:]);body=struct.pack('!I',size)
                    elif op==4:
                        self.case.connection.close();body=b''
                    else:return
                    self.b.send(HEADER.pack(magic,version,op,0,reserved,sequence,len(body),grant)+body)
                    if op==4:return
            except (OSError,ValueError):pass
            finally:self.b.close()
        self.proxy=threading.Thread(target=proxy,daemon=True);self.proxy.start()
        self.channel=NativeTlsHandoff(descriptor=self.a.detach(),peer_pid=os.getpid(),peer_uid=os.geteuid(),
            creator_pid=os.getpid(),creator_uid=os.geteuid(),grant_ref='3'*64,
            info_digest=hashlib.sha256(self.info).hexdigest(),authorize=lambda:self.channel_allowed)
        _,self.transport,self.profile=release_fixture(lambda:self.case.case.now)
        self.transport.payload_change=lambda p:p.update(protocol='imortal-native-uniswap-admission-receipt-v1')
        scope=dict(native_grant_ref='3'*64,info_digest=self.channel.channel_info()['info_digest'],
            plan_digest=digest(self.case.args['plan']),root_request_digest=digest(self.case.args['challenge']),
            operator_digest=self.case.args['operator_digest'],native_pid=os.getpid(),native_uid=os.geteuid(),
            creator_pid=os.getpid(),creator_uid=os.geteuid(),worker_pid=os.getpid(),worker_uid=os.geteuid())
        self.admission=SignedNativeUniswapAdmission(transport=self.transport,signature_profile=self.profile,
            clock=lambda:self.case.case.now,minimum_revision=2,expected_scope=scope)
        self.addCleanup(self.finish)
    def finish(self):
        self.case.go.set();self.channel.close();self.b.close()
        self.proxy.join(timeout=10);self.assertFalse(self.proxy.is_alive())
    def factory(self,**changes):
        args={k:v for k,v in self.case.options.items() if k!='context'}
        value=ProtectedNativeUniswapInputFactory(**{**args,'admission':self.admission,**changes})
        self.addCleanup(value.close);return value
    def serve(self,factory,**changes):
        self.case.go.set()
        return factory.serve(**{'channel':self.channel,'binding':self.case.binding,'remaining':lambda:30,**changes})
    def test_public_proof_then_private_input_then_inactive_encrypted_staging(self):
        factory=self.factory();original=ProtectedUniswapEnrollmentAuthorization.stage_input
        def capture(service,**args):
            self.key_buffers.append(args['api_key']);return original(service,**args)
        with patch.object(ProtectedUniswapEnrollmentAuthorization,'stage_input',capture):result=self.serve(factory)
        self.case.thread.join(timeout=5)
        self.assertTrue(self.case.result['proof_verified']);self.assertTrue(self.case.result['input_sent'])
        self.assertTrue(result['staged']);self.assertFalse(result['activated']);self.assertEqual(self.case.root_state(),'signed')
        self.assertEqual(self.calls[0],1);self.assertIn(3,self.calls[:self.calls.index(2)])
        self.assertTrue(self.key_buffers);self.assertFalse(any(self.key_buffers[0]))

    def test_constructor_plan_never_invokes_copy_hook(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return {}
        with self.assertRaises(CustodyDenied):self.factory(plan={'request':Poison()})
        self.assertEqual(touched,[])
    def test_unsigned_or_revoked_admission_prevents_root_and_private_input(self):
        self.transport.approved=False
        with self.assertRaises(CustodyDenied):self.serve(self.factory())
        self.assertEqual(self.case.root_state(),'issued');self.assertNotIn(2,self.calls)
    def test_revoked_peer_prevents_root_and_private_input(self):
        self.case.peer_allowed=False
        with self.assertRaises(CustodyDenied):self.serve(self.factory())
        self.assertEqual(self.case.root_state(),'issued');self.assertNotIn(2,self.calls)
    def test_wrong_plan_cannot_reuse_signed_native_admission(self):
        self.admission.scope['plan_digest']='0'*64
        with self.assertRaises(CustodyDenied):self.factory()
        self.assertEqual(self.case.root_state(),'issued');self.assertNotIn(2,self.calls)
    def test_snp_binding_substitution_prevents_root_and_private_input(self):
        with self.assertRaises(CustodyDenied):self.serve(self.factory(),binding={**self.case.binding,'release_digest':'0'*64})
        self.assertEqual(self.case.root_state(),'issued');self.assertNotIn(2,self.calls)
    def test_release_revocation_burns_consumed_root_without_input(self):
        self.case.tls.status_transport.approved=False
        with self.assertRaises(CustodyDenied):self.serve(self.factory())
        self.assertEqual(self.case.root_state(),'uncertain');self.assertNotIn(2,self.calls)
    def test_bad_deadline_denies_before_root_consumption(self):
        with self.assertRaises(CustodyDenied):self.serve(self.factory(),remaining=lambda:float('nan'))
        self.assertEqual(self.case.root_state(),'issued');self.assertNotIn(2,self.calls)
    def test_legacy_ssl_and_native_transports_are_not_interchangeable(self):
        with self.assertRaises(CustodyDenied):self.factory().serve(channel=self.case.connection,binding=self.case.binding,remaining=lambda:30)
        legacy=self.case.factory()
        with self.assertRaises(CustodyDenied):legacy.serve(connection=self.channel,binding=self.case.binding,remaining=lambda:30)
        self.assertEqual(self.case.root_state(),'issued');self.assertNotIn(2,self.calls)
    def test_revocation_after_storage_withholds_ack_and_wipes_input(self):
        original=ProtectedUniswapEnrollmentAuthorization.stage_input
        def revoke(service,**args):
            self.key_buffers.append(args['api_key']);result=original(service,**args);self.transport.approved=False;return result
        with patch.object(ProtectedUniswapEnrollmentAuthorization,'stage_input',revoke):
            with self.assertRaises(CustodyDenied):self.serve(self.factory())
        self.assertEqual(self.case.root_state(),'signed');self.assertFalse(any(self.key_buffers[0]))
    def test_invalid_header_binding_denies_before_credential_read(self):
        self.corrupt_header=True
        with self.assertRaises(CustodyDenied):self.serve(self.factory())
        self.assertEqual(self.calls.count(2),2) # Public prefix/header, no API bytes.
        self.assertEqual(self.case.root_state(),'uncertain')
    def test_network_interruption_after_storage_remains_inactive_and_not_retried(self):
        self.drop_ack=True;factory=self.factory()
        with self.assertRaises(CustodyDenied):self.serve(factory)
        self.assertEqual(self.case.root_state(),'signed');self.assertTrue(factory._closed)
        self.assertNotIn('receipt',self.case.result)
        with self.assertRaises(CustodyDenied):self.serve(factory)
    def test_successful_factory_cannot_be_replayed(self):
        factory=self.factory();self.serve(factory)
        with self.assertRaises(CustodyDenied):self.serve(factory)
        self.assertEqual(self.case.root_state(),'signed')
