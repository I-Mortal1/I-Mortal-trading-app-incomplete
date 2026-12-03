"""Opt-in separate-process native tests. Fixture authority is NOT production trust."""
import array,copy,hashlib,os,socket,struct,subprocess,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.tee_ed25519 import ProtectedEd25519Engine,TeeEd25519Vault
from imortal_custody.native_ed25519_process import NativeEd25519ProcessProvider,HEADER,MAGIC

@unittest.skipUnless(os.environ.get('IMORTAL_NATIVE_WORKER_FIXTURE'),'explicit disposable native worker fixture required')
class NativeWorkerTests(unittest.TestCase):
    def setUp(self):
        binary=Path(os.environ['IMORTAL_NATIVE_WORKER_FIXTURE'])
        if binary.resolve()!=binary or not binary.is_file() or binary.stat().st_nlink!=1 or not str(binary).startswith('/var/tmp/imortal-native-worker-'):self.fail('private disposable fixture required')
        self.binary=binary;self.allowed=True;self.process=None;self.client=None;self.channel=None;self.expected_exit=(0,)
        self.revoke_after_response=False;self.sign_checks=0
        self.scope={'protocol':'imortal-tee-solana-key-v1','account_ref':'a'*64,'device_ref':'b'*64,'key_ref':'c'*64,'network_ref':'d'*64,'revision':1}
        self.message=b'native-worker-public-signature-interoperability-only'
        self.start()
        outer=self
        class Root:
            envelope=None;reserved=False
            def __init__(self):self.consumed=set();self.finished=[]
            def reserve_key(self,auth):
                if self.reserved:raise ValueError()
                self.reserved=True;return copy.deepcopy(outer.scope)
            def authorize_provision(self,scope,auth):return outer.allowed and scope==outer.scope
            def commit_key(self,scope,envelope,auth):self.envelope=copy.deepcopy(envelope);return outer.allowed
            def load_key_reference(self,ref,auth):return copy.deepcopy(self.envelope)
            def load_key(self,*_):raise AssertionError('legacy private record read forbidden')
            def authorize_sign(self,scope,envelope_hash,message_hash,auth):return outer.allowed and scope==outer.scope and envelope_hash==digest(self.envelope) and message_hash==hashlib.sha256(outer.message).hexdigest()
            def consume_sign(self,scope,envelope_hash,message_hash,auth):
                token=digest(auth)
                if token in self.consumed:return False
                self.consumed.add(token);return True
            def finish_sign(self,*args):self.finished.append(args[-2]);return outer.allowed
        self.root=Root()
        self.engine=ProtectedEd25519Engine(binding_digest='ee'*32,receipt_public_key=self.pin,enroll=self.client.enroll,sign=self.client.sign,current=lambda _:self.allowed)
        self.vault=TeeEd25519Vault(root=self.root,engine=self.engine,tee_guard=lambda *_:self.allowed)

    def start(self,*,wrong_pid=False,wrong_pin=False):
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        parent.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);parent.settimeout(5)
        self.channel=parent
        self.process=subprocess.Popen([str(self.binary),str(child.fileno())],pass_fds=(child.fileno(),),env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        child.close()
        hello=parent.recv(256,socket.MSG_PEEK)
        self.assertEqual(len(hello),80)
        # Software fixture only: observed ephemeral public pin is NOT independent
        # production enrollment. Product constructor never learns its own pin.
        self.pin=hello[48:80]
        def current(op):
            if op['protocol']=='imortal-native-ed25519-sign-v2':
                self.sign_checks+=1
                if self.revoke_after_response and self.sign_checks==2:self.allowed=False
            return self.allowed
        self.client=NativeEd25519ProcessProvider(channel=parent,worker_pid=self.process.pid+int(wrong_pid),worker_uid=os.getuid(),engine_binding='ee'*32,receipt_public_key=b'\x01'*32 if wrong_pin else self.pin,current=current)

    def stop(self):
        if self.client:self.client.close()
        if self.channel:self.channel.close()
        if self.process:
            try:code=self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:self.process.kill();self.fail('owned native child failed to terminate')
            self.assertIn(code,self.expected_exit)
            self.process=None
    def tearDown(self):self.stop()

    def test_full_native_enrollment_and_signature_without_python_private_keys(self):
        enrolled=self.vault.provision('fixture-provision')
        signature=self.vault.sign(self.scope['key_ref'],self.message,{'fixture_request':1})
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(enrolled['public_key'])).verify(signature,self.message)
        self.assertEqual(len(signature),64);self.assertEqual(len(self.root.finished),1)
        self.assertNotIn('ciphertext',self.root.envelope);self.assertNotIn('wrapped_dek',self.root.envelope)
        with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,{'fixture_request':1})

    def test_robinhood_scope_uses_separate_native_purpose(self):
        from imortal_custody.robinhood_signing import RobinhoodEd25519Vault
        self.scope['protocol']='imortal-tee-robinhood-key-v1'
        vault=RobinhoodEd25519Vault(root=self.root,engine=self.engine,tee_guard=lambda *_:self.allowed)
        enrolled=vault.provision('fixture-provision')
        signature=vault.sign(self.scope['key_ref'],self.message,{'fixture_request':1})
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(enrolled['public_key'])).verify(signature,self.message)

    def test_revoked_parent_never_sends_private_use(self):
        self.vault.provision('fixture-provision');self.allowed=False
        with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,{'fixture_request':1})
        self.assertEqual(self.root.consumed,set())

    def test_tampered_reference_and_message_are_denied(self):
        self.vault.provision('fixture-provision')
        original=copy.deepcopy(self.root.envelope)
        self.root.envelope['engine_key_ref']='f'*64
        with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,{'fixture_request':1})
        self.root.envelope=original
        with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],b'other-message',{'fixture_request':2})

    def test_native_replay_denial_is_uncertain_and_channel_not_reused(self):
        scope=copy.deepcopy(self.scope)
        op={'protocol':'imortal-native-ed25519-enroll-v2','engine_binding':'ee'*32,'scope':scope,'authorization_digest':'a'*64,'nonce':'b'*64}
        self.client.enroll(op)
        with self.assertRaises(CustodyDenied):self.client.enroll(op)
        self.assertTrue(self.client._closed)

    def test_no_seed_import_opcode_or_error_echo(self):
        packet=HEADER.pack(MAGIC,9,0,0,0,0)
        self.channel.send(packet);frame=self.channel.recv(256)
        self.assertEqual(frame,HEADER.pack(MAGIC,9,1,0,0,0))

    def test_malformed_and_oversize_packets_terminate_without_echo(self):
        self.expected_exit=(2,)
        self.channel.send(b'X'*9000)
        self.assertEqual(self.channel.recv(256),b'')

    def test_missing_independent_pin_and_wrong_pid_deny(self):
        self.stop();self.expected_exit=(0,2)
        with self.assertRaises(CustodyDenied):self.start(wrong_pin=True)
        self.stop()
        with self.assertRaises(CustodyDenied):self.start(wrong_pid=True)

    def test_revocation_after_native_reply_withholds_signature_and_burns_root(self):
        self.vault.provision('fixture-provision');self.revoke_after_response=True
        authorization={'fixture_request':1}
        with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,authorization)
        self.assertEqual(self.root.finished,[]);self.assertTrue(self.client._closed)
        self.assertIn(digest(authorization),self.root.consumed)
        self.allowed=True
        with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,authorization)

    def test_descriptor_injection_is_closed_without_read_or_echo(self):
        self.expected_exit=(2,)
        descriptor=os.open('/dev/null',os.O_RDONLY)
        try:self.channel.sendmsg([HEADER.pack(MAGIC,9,0,0,0,0)],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[descriptor]))])
        finally:os.close(descriptor)
        self.assertEqual(self.channel.recv(256),b'')

    def test_busy_channel_has_no_queue_and_does_not_close_pending_owner(self):
        self.client._busy.acquire()
        try:
            operation={'protocol':'imortal-native-ed25519-enroll-v2','engine_binding':'ee'*32,'scope':copy.deepcopy(self.scope),'authorization_digest':'a'*64,'nonce':'b'*64}
            with self.assertRaises(CustodyDenied):self.client.enroll(operation)
            self.assertFalse(self.client._closed)
        finally:self.client._busy.release()

    def test_caller_configuration_rebinding_denies(self):
        self.client.pid+=1
        with self.assertRaises(CustodyDenied):self.client.enroll({'protocol':'imortal-native-ed25519-enroll-v2','engine_binding':'ee'*32,'scope':copy.deepcopy(self.scope),'authorization_digest':'a'*64,'nonce':'b'*64})

    def test_forked_sender_cannot_use_inherited_parent_endpoint(self):
        self.expected_exit=(2,)
        actor=os.fork()
        if actor==0:
            try:self.channel.send(HEADER.pack(MAGIC,9,0,0,0,0))
            except Exception:os._exit(1)
            os._exit(0)
        _,status=os.waitpid(actor,0)
        self.assertEqual(status,0)
        # The valid parent gets a bounded status for opcode 9; the foreign child
        # is instead rejected before dispatch by kernel-supplied sender PID.
        self.assertEqual(self.channel.recv(256),b'')

    def test_parent_cannot_open_native_private_memory(self):
        # Permission check only: no address lookup or process-memory read.
        descriptor=None
        try:
            with self.assertRaises(PermissionError):
                descriptor=os.open('/proc/'+str(self.process.pid)+'/mem',os.O_RDONLY|os.O_CLOEXEC)
        finally:
            if descriptor is not None:os.close(descriptor)
