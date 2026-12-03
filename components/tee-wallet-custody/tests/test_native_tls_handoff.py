"""Real Linux credential-bearing sockets; native peer/root policy are synthetic."""
import array,hashlib,os,socket,struct,sys,threading,unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.native_tls_handoff import NativeTlsHandoff,HEADER

@unittest.skipUnless(sys.platform=='linux' and os.geteuid()!=0,'requires non-root Linux peer credentials')
class Tests(unittest.TestCase):
    def setUp(self):
        self.allowed=True;self.channel=None;self.sent=[];self.mode='ok';self.thread=None
        self.info=bytearray(234);struct.pack_into('!H',self.info,0,0x0304);self.info[2]=2;self.info[202:234]=b's'*32
        self.a,self.b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        for s in (self.a,self.b):s.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);s.settimeout(3)
        self.addCleanup(self.cleanup)
    def cleanup(self):
        if self.channel is not None:self.channel._retire()
        self.a.close();self.b.close()
        if self.thread is not None:self.thread.join(timeout=4);self.assertFalse(self.thread.is_alive())
    def open(self,mode='ok',**changes):
        self.mode=mode
        def peer():
            try:
                while True:
                    raw=self.b.recv(52+65536+1)
                    if not raw:return
                    magic,v,op,status,r,seq,size,grant=HEADER.unpack_from(raw);self.sent.append(op)
                    body=bytes(self.info) if op==1 else b'synthetic-owned-input' if op==2 else struct.pack('!I',size) if op==3 else b''
                    if mode=='revoke-read' and op==2:self.allowed=False
                    if mode=='bad-info' and op==1:body=b'X'*234
                    if mode=='bad-sequence':seq+=1
                    response=HEADER.pack(magic,v,op,status,r,seq,len(body),grant)+body
                    if mode=='rights':
                        fd=os.open('/dev/null',os.O_RDONLY)
                        try:self.b.sendmsg([response],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))])
                        finally:os.close(fd)
                        return
                    self.b.send(response)
                    if op==4:return
            except OSError:pass
        self.thread=threading.Thread(target=peer,daemon=True);self.thread.start()
        args=dict(descriptor=self.a.detach(),peer_pid=os.getpid(),peer_uid=os.geteuid(),creator_pid=os.getpid(),
                  creator_uid=os.geteuid(),grant_ref='3'*64,info_digest=hashlib.sha256(self.info).hexdigest(),authorize=lambda:self.allowed)
        self.channel=NativeTlsHandoff(**{**args,**changes});return self.channel
    def test_owned_read_write_and_close(self):
        channel=self.open();value=channel.read_owned(128);self.assertEqual(value,b'synthetic-owned-input');value[:]=b'\0'*len(value)
        ack=bytearray(b'ack');self.assertEqual(channel.write_owned(ack),3);self.assertFalse(any(ack))
        channel.close();self.assertEqual(self.sent,[1,2,3,4])
    def test_wrong_sender_denied(self):
        with self.assertRaises(CustodyDenied):self.open(peer_pid=os.getpid()+1)
    def test_wrong_creator_denied(self):
        with self.assertRaises(CustodyDenied):self.open(creator_pid=os.getpid()+1)
    def test_public_info_substitution_denied(self):
        with self.assertRaises(CustodyDenied):self.open('bad-info')
    def test_sequence_replay_denied(self):
        with self.assertRaises(CustodyDenied):self.open('bad-sequence')
    def test_descriptor_transfer_denied(self):
        with self.assertRaises(CustodyDenied):self.open('rights')
    def test_revocation_after_receive_withholds_result(self):
        channel=self.open('revoke-read')
        with self.assertRaises(CustodyDenied) as error:channel.read_owned(128)
        self.assertNotIn('synthetic-owned-input',str(error.exception));self.assertTrue(channel._closed)
    def test_authorization_requires_boolean_true(self):
        with self.assertRaises(CustodyDenied):self.open(authorize=lambda:1)
    def test_owned_write_wiped_when_revoked(self):
        channel=self.open();self.allowed=False;value=bytearray(b'synthetic-only')
        with self.assertRaises(CustodyDenied):channel.write_owned(value)
        self.assertFalse(any(value))
    def test_method_profile_change_denied(self):
        channel=self.open();channel._authorize=lambda:True
        with self.assertRaises(CustodyDenied):channel.read_owned(128)
    def test_read_bounds_and_input_type(self):
        channel=self.open()
        for limit in (0,True,65537):
            with self.assertRaises(CustodyDenied):channel.read_owned(limit)
        with self.assertRaises(CustodyDenied):channel.write_owned(b'immutable-input')
    def test_zero_grant_denied(self):
        with self.assertRaises(CustodyDenied):self.open(grant_ref='0'*64)
    def test_cleanup_after_revocation_does_not_need_new_authority(self):
        channel=self.open();self.allowed=False;channel.close();self.assertTrue(channel._closed)

    def test_channel_info_decodes_exact_native_layout_without_io(self):
        struct.pack_into('!I',self.info,4,0x81000001)
        for start,end,value in ((8,40,1),(40,74,2),(74,106,3),(106,138,4),(138,170,5),(170,202,6),(202,234,7)):
            self.info[start:end]=bytes([value])*(end-start)
        channel=self.open();info=channel.channel_info()
        self.assertEqual(info,dict(tls_version=0x0304,profile=2,handle=0x81000001,
            spki_digest='01'*32,name='02'*34,policy_digest='03'*32,workload_digest='04'*32,
            bootstrap_digest='05'*32,peer_digest='06'*32,session_digest='07'*32,
            info_digest=hashlib.sha256(self.info).hexdigest()))
        info['peer_digest']='ff'*32
        self.assertEqual(channel.channel_info()['peer_digest'],'06'*32)
        self.assertEqual(self.sent,[1])

    def test_channel_info_denies_revocation(self):
        channel=self.open();self.allowed=False
        with self.assertRaises(CustodyDenied):channel.channel_info()
        self.assertTrue(channel._closed)

    def test_channel_info_substitution_blocks_private_read(self):
        channel=self.open();channel.public_info=bytes(234)
        with self.assertRaises(CustodyDenied):channel.read_owned(128)
        self.assertEqual(self.sent,[1]);self.assertTrue(channel._closed)

    def test_channel_info_requires_immutable_bytes(self):
        channel=self.open();channel.public_info=bytearray(self.info)
        with self.assertRaises(CustodyDenied):channel.channel_info()
        self.assertTrue(channel._closed)

    def test_channel_info_mutation_during_authorization_denies(self):
        # Keep the authorizer identity fixed from construction.
        armed=[False]
        def authorize():
            if armed[0]:self.channel.public_info=bytes(234)
            return True
        channel=self.open(authorize=authorize);armed[0]=True
        with self.assertRaises(CustodyDenied):channel.channel_info()
        self.assertTrue(channel._closed)

if __name__=='__main__':unittest.main()
