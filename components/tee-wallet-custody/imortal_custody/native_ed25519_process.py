"""Bounded Linux native-worker client. Public references/messages/signatures only.

Receives an already connected, credential-enabled seqpacket endpoint from the
accepted factory. No worker spawning, key import, discovery or receipt-pin learning.
Socket credentials/receipt signatures do not themselves approve a TEE workload.
"""
import array,base64,hashlib,os,socket,struct,threading
from types import MethodType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .tee_ed25519 import scope_snapshot

MAGIC=b'IMNED002'
HEADER=struct.Struct('!8sBBBBI')

class NativeEd25519ProcessProvider:
    def __init__(self,*,channel,worker_pid,worker_uid,engine_binding,receipt_public_key,current):
        try:
            if type(channel) is not socket.socket or channel.family!=socket.AF_UNIX or channel.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_SEQPACKET:raise ValueError()
            if channel.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)!=1:raise ValueError()
            if type(worker_pid) is not int or not 0<worker_pid<=0x7fffffff or type(worker_uid) is not int or not 0<=worker_uid<=0xffffffff:raise ValueError()
            hex_digest(engine_binding)
            if engine_binding=='0'*64 or type(receipt_public_key) is not bytes or len(receipt_public_key)!=32 or receipt_public_key==bytes(32) or not callable(current):raise ValueError()
            self.channel,self.pid,self.uid=channel,worker_pid,worker_uid
            self.binding,self.receipt,self.current=engine_binding,receipt_public_key,current
            self._owner=os.getpid();self._fd=channel.fileno();self._busy=threading.Lock();self._closed=False;self._references={}
            self._configuration=(channel,worker_pid,worker_uid,engine_binding,receipt_public_key,current,self._fd,self._owner)
            channel.settimeout(5)
            self._check({'protocol':'imortal-native-worker-handshake-v2','engine_binding':engine_binding})
            hello=self._receive(0,64)
            if hello!=bytes.fromhex(engine_binding)+receipt_public_key:raise ValueError()
            self._check({'protocol':'imortal-native-worker-handshake-v2','engine_binding':engine_binding})
        except Exception:
            if type(channel) is socket.socket:channel.close()
            raise CustodyDenied('ENROLLED_NATIVE_ED25519_CHANNEL_REQUIRED') from None

    def _profile(self):
        pins=self._configuration
        if (self._closed is not False or type(pins) is not tuple or len(pins)!=8
                or type(self.channel) is not socket.socket or self.channel is not pins[0]
                or any(type(v) is not int for v in (self.pid,self.uid,self._fd,self._owner,pins[1],pins[2],pins[6],pins[7]))
                or type(self.binding) is not str or type(pins[3]) is not str
                or type(self.receipt) is not bytes or type(pins[4]) is not bytes
                or (self.pid,self.uid,self.binding,self.receipt,self._fd,self._owner)
                    !=(pins[1],pins[2],pins[3],pins[4],pins[6],pins[7])
                or not(self.current is pins[5]or(type(self.current) is MethodType and type(pins[5]) is MethodType
                    and self.current.__self__ is pins[5].__self__ and self.current.__func__ is pins[5].__func__))
                or os.getpid()!=self._owner or self.channel.fileno()!=self._fd):raise ValueError()

    def _check(self,operation):
        operation=snapshot_public_json(operation);pins=self._configuration
        NativeEd25519ProcessProvider._profile(self)
        if self.current(snapshot_public_json(operation)) is not True:raise ValueError()
        if self._configuration is not pins:raise ValueError()
        NativeEd25519ProcessProvider._profile(self)

    def _receive(self,opcode,length):
        frame,control,flags,_=self.channel.recvmsg(256,socket.CMSG_SPACE(64),socket.MSG_CMSG_CLOEXEC)
        credentials=[];unexpected=False
        for level,kind,value in control:
            if level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS and len(value)==12:credentials.append(struct.unpack('iII',value))
            else:
                unexpected=True
                if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS:
                    descriptors=array.array('i');descriptors.frombytes(value[:len(value)//descriptors.itemsize*descriptors.itemsize])
                    for descriptor in descriptors:os.close(descriptor)
        if flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) or unexpected or len(credentials)!=1 or credentials[0][:2]!=(self.pid,self.uid):raise ValueError()
        if len(frame)<16:raise ValueError()
        marker,op,status,reserved1,reserved2,size=HEADER.unpack(frame[:16])
        if marker!=MAGIC or op!=opcode or reserved1 or reserved2 or size!=len(frame)-16 or status or size!=length:raise ValueError()
        return frame[16:]

    def _scope(self,scope):
        scope=snapshot_public_json(scope)
        if type(scope) is not dict:raise ValueError()
        protocol=scope.get('protocol')
        purpose={'imortal-tee-solana-key-v1':1,'imortal-tee-robinhood-key-v1':2}.get(protocol)
        if purpose is None:raise ValueError()
        scope=scope_snapshot(scope,protocol)
        if scope['revision']>0x7fffffff:raise ValueError()
        return b''.join(bytes.fromhex(scope[k]) for k in ('account_ref','device_ref','key_ref','network_ref'))+struct.pack('!IB3x',scope['revision'],purpose)

    def _exchange(self,opcode,operation,body,length):
        acquired=False
        try:
            operation=snapshot_public_json(operation)
            self._profile()
            if not self._busy.acquire(blocking=False):raise ValueError()
            acquired=True
            self._check(operation)
            frame=HEADER.pack(MAGIC,opcode,0,0,0,len(body))+body
            if len(frame)>8480 or self.channel.send(frame)!=len(frame):raise ValueError()
            result=self._receive(opcode,length)
            self._check(operation)
            return result
        except Exception:
            # Never retry an uncertain request or reuse its channel.
            if acquired:self._closed=True;self.channel.close()
            raise CustodyDenied('NATIVE_ED25519_REQUEST_DENIED_OR_UNCERTAIN') from None
        finally:
            if acquired:self._busy.release()

    def enroll(self,operation):
        require_accepted_treasury_jit_signing()
        received=False
        try:
            operation=snapshot_public_json(operation)
            if type(operation) is not dict or set(operation)!={'protocol','engine_binding','scope','authorization_digest','nonce'} or operation['protocol']!='imortal-native-ed25519-enroll-v2' or operation['engine_binding']!=self.binding:raise ValueError()
            if len(self._references)>=15:raise ValueError()
            body=self._scope(operation['scope'])+bytes.fromhex(hex_digest(operation['authorization_digest']))+bytes.fromhex(hex_digest(operation['nonce']))
            raw=self._exchange(1,operation,body,192)
            received=True
            ref,pub,signature,possession=raw[:32],raw[32:64],raw[64:128],raw[128:]
            if ref==bytes(32) or pub==bytes(32) or ref.hex() in self._references:raise ValueError()
            payload={'protocol':'imortal-native-ed25519-enrollment-receipt-v2','operation_digest':digest(operation),'engine_binding':self.binding,'engine_key_ref':ref.hex(),'public_key':pub.hex()}
            Ed25519PublicKey.from_public_bytes(self.receipt).verify(signature,canonical(payload))
            Ed25519PublicKey.from_public_bytes(pub).verify(possession,canonical(operation))
            receipt={'payload':payload,'signature':base64.b64encode(signature).decode(),'possession_signature':base64.b64encode(possession).decode()}
            envelope={'protocol':'imortal-native-ed25519-reference-v2','scope':operation['scope'],'public_key':pub.hex(),'engine_key_ref':ref.hex(),'engine_binding':self.binding,'enrollment_operation':operation,'enrollment_receipt':receipt}
            self._references[ref.hex()]=(pub,snapshot_public_json(operation['scope']),digest(envelope))
            return receipt
        except Exception:
            if received:self.close()
            raise CustodyDenied('NATIVE_ED25519_ENROLLMENT_DENIED_OR_UNCERTAIN') from None

    def sign(self,operation,message):
        require_accepted_treasury_jit_signing()
        received=False
        try:
            operation=snapshot_public_json(operation)
            if type(operation) is not dict or set(operation)!={'protocol','engine_binding','engine_key_ref','scope','envelope_digest','message_sha256','authorization_digest'} or operation['protocol']!='imortal-native-ed25519-sign-v2' or operation['engine_binding']!=self.binding:raise ValueError()
            if type(message) is not bytes or not 1<=len(message)<=8192 or hashlib.sha256(message).hexdigest()!=operation['message_sha256']:raise ValueError()
            pub,scope,envelope=self._references[operation['engine_key_ref']]
            if scope!=operation['scope'] or envelope!=operation['envelope_digest']:raise ValueError()
            body=self._scope(scope)+bytes.fromhex(hex_digest(operation['authorization_digest']))+bytes.fromhex(hex_digest(operation['engine_key_ref']))+bytes.fromhex(hex_digest(envelope))+hashlib.sha256(message).digest()+struct.pack('!I',len(message))+message
            signature=self._exchange(2,operation,body,64)
            received=True
            Ed25519PublicKey.from_public_bytes(pub).verify(signature,message)
            return signature
        except Exception:
            if received:self.close()
            raise CustodyDenied('NATIVE_ED25519_SIGNATURE_DENIED_OR_UNCERTAIN') from None

    def close(self):
        # EOF makes the owned worker erase volatile keys; never transparently restart.
        self._closed=True;self.channel.close()
