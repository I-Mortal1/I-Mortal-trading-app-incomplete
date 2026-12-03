"""I_Mortal Linux inherited native TLS handoff; never an SSLSocket fallback.

No listener, grant issuer, accepting process authority or software TLS key. The
factory must independently approve both processes, scope and channel metadata.
Public registry IPC is a different protocol and is not accepted here.
"""
import array
import hashlib
import math
import os
import socket
import struct
import sys
import threading
import time
from .common import CustodyDenied,hex_digest

HEADER=struct.Struct('!8sBBBBII32s')


class NativeTlsHandoff:
    def __init__(self, *, descriptor, peer_pid, peer_uid, creator_pid, creator_uid,
                 grant_ref, info_digest, authorize):
        self._socket=None;self._closed=False
        try:
            if (sys.platform!='linux' or os.geteuid()==0 or type(descriptor) is not int or descriptor<3
                    or any(type(v) is not int for v in (peer_pid,peer_uid,creator_pid,creator_uid))
                    or peer_pid<=0 or peer_uid<=0 or creator_pid<=0 or creator_uid<0 or not callable(authorize)):
                raise ValueError()
            self._socket=socket.socket(fileno=descriptor);os.set_inheritable(descriptor,False)
            if (self._socket.family!=socket.AF_UNIX
                    or self._socket.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_SEQPACKET
                    or self._socket.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)!=1):raise ValueError()
            self._creator=(creator_pid,creator_uid);self._peer=(peer_pid,peer_uid)
            pid,uid,_=struct.unpack('=iII',self._socket.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if (pid,uid)!=self._creator:raise ValueError()
            self._grant=bytes.fromhex(hex_digest(grant_ref));self._digest=hex_digest(info_digest)
            if not any(self._grant) or self._digest=='0'*64:raise ValueError()
            self._authorize=authorize;self._monotonic=time.monotonic
            self._thread=threading.get_ident();self._sequence=1;self._last=self._started=self._monotonic()
            self._pins=(self._socket,authorize,self._monotonic,self._grant,self._digest,self._creator,self._peer,self._started,self._thread)
            self._lock=threading.Lock()
            info=self._exchange(1,b'',234)
            try:
                if (len(info)!=234 or hashlib.sha256(info).hexdigest()!=self._digest
                        or struct.unpack('!H',info[:2])[0]!=0x0304 or info[2] not in (2,3,4) or info[3]!=0
                        or not any(memoryview(info)[202:234])):
                    raise ValueError()
                self.public_info=bytes(info)  # Public enrolled channel/peer metadata only.
            finally:info[:]=b'\0'*len(info)
            self._current()
        except Exception:
            if self._socket is None and sys.platform=='linux' and type(descriptor) is int and descriptor>=3:
                try:os.close(descriptor)
                except OSError:pass
            self._retire()
            raise CustodyDenied('ENROLLED_NATIVE_TLS_HANDOFF_REQUIRED') from None

    def _current(self):
        if (self._closed or threading.get_ident()!=self._thread
                or (self._socket,self._authorize,self._monotonic,self._grant,self._digest,self._creator,self._peer,self._started,self._thread)!=self._pins
                or self._socket.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)!=1):raise ValueError()
        pid,uid,_=struct.unpack('=iII',self._socket.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if (pid,uid)!=self._creator or self._authorize() is not True:raise ValueError()
        if (self._socket,self._authorize,self._monotonic,self._grant,self._digest,self._creator,self._peer,self._started,self._thread)!=self._pins:
            raise ValueError()
        if self._sequence>1:
            info=self.public_info
            if type(info) is not bytes or len(info)!=234 or hashlib.sha256(info).hexdigest()!=self._digest:
                raise ValueError()
        now=self._monotonic()
        if (type(now) is not float or not math.isfinite(now) or not self._last<=now
                or not 0<=now-self._started<60):raise ValueError()
        self._last=now;return 60-(now-self._started)

    def channel_info(self):
        """Current public observation for trusted composition, not attestation.

        The expected digest was supplied independently at construction. No new
        native Info command is sent (that command is first-only). Both Python
        authorization and the original immutable snapshot are checked around
        decoding; private data never enters this method.
        """
        try:
            self._current();info=self.public_info
            result=dict(tls_version=struct.unpack_from('!H',info)[0],profile=info[2],
                handle=struct.unpack_from('!I',info,4)[0],spki_digest=info[8:40].hex(),
                name=info[40:74].hex(),policy_digest=info[74:106].hex(),
                workload_digest=info[106:138].hex(),bootstrap_digest=info[138:170].hex(),
                peer_digest=info[170:202].hex(),session_digest=info[202:234].hex(),
                info_digest=self._digest)
            self._current()
            if self.public_info is not info:raise ValueError()
            return result
        except Exception:
            self._retire()
            raise CustodyDenied('NATIVE_TLS_CHANNEL_INFO_DENIED') from None

    def _retire(self):
        self._closed=True
        if self._socket is not None:
            try:self._socket.close()
            except Exception:pass

    def _exchange(self,command,body,limit,*,deadline=None):
        acquired=False;packet=result=None;sequence=self._sequence
        def remaining():
            native_budget=self._current()
            if deadline is None:
                return native_budget
            if type(deadline) is not float or not math.isfinite(deadline) or deadline<=self._last:
                raise ValueError()
            return min(native_budget,deadline-self._last)
        try:
            acquired=self._lock.acquire(blocking=False)
            if not acquired or self._sequence>512 or len(body)>65536:raise ValueError()
            self._socket.settimeout(remaining())
            head=HEADER.pack(b'IMTLS001',1,command,0,0,self._sequence,len(body),self._grant)
            if self._socket.sendmsg([head,memoryview(body)])!=len(head)+len(body):raise ValueError()
            self._socket.settimeout(remaining());packet=bytearray(52+limit+1)
            n,ancillary,flags,_=self._socket.recvmsg_into([packet],512,socket.MSG_CMSG_CLOEXEC)
            credentials=0;bad=False
            for level,kind,data in ancillary:
                if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS:
                    descriptors=array.array('i');descriptors.frombytes(data[:len(data)-len(data)%descriptors.itemsize])
                    for fd in descriptors:
                        # Rejected rights never become a capability. A failed
                        # close must not skip the remaining received handles.
                        # Do not retry a close: Linux may already have released
                        # that descriptor number before reporting an error.
                        try:os.close(fd)
                        except OSError:pass
                    bad=True
                elif level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS:
                    credentials+=1
                    if len(data)!=12 or struct.unpack('=iII',data)[:2]!=self._peer:bad=True
                else:bad=True
            if bad or credentials!=1 or flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) or not 52<=n<=52+limit:raise ValueError()
            magic,version,op,status,reserved,seq,length,grant=HEADER.unpack_from(packet)
            if ((magic,version,op,status,reserved,seq,grant)!=(b'IMTLS001',1,command,0,0,self._sequence,self._grant)
                    or length!=n-52):raise ValueError()
            remaining();result=bytearray(memoryview(packet)[52:n]);remaining()
            if self._sequence!=sequence:raise ValueError()
            self._sequence+=1;return result
        except Exception:
            if result is not None:result[:]=b'\0'*len(result)
            self._retire()
            raise CustodyDenied('NATIVE_TLS_HANDOFF_DENIED_OR_UNCERTAIN') from None
        finally:
            if packet is not None:packet[:]=b'\0'*len(packet)
            if acquired:self._lock.release()

    def read_owned(self,limit,*,deadline=None):
        if type(limit) is not int or not 1<=limit<=65536:raise CustodyDenied('BOUNDED_NATIVE_TLS_READ_REQUIRED')
        result=self._exchange(2,struct.pack('!I',limit),limit,deadline=deadline)
        if not result:
            self._retire();raise CustodyDenied('NATIVE_TLS_EMPTY_READ_DENIED')
        return result

    def write_owned(self,value,*,deadline=None):
        response=None
        try:
            if type(value) is not bytearray or not 1<=len(value)<=65536:raise ValueError()
            response=self._exchange(3,value,4,deadline=deadline)
            if len(response)!=4 or struct.unpack('!I',response)[0]!=len(value):raise ValueError()
            return len(value)
        except Exception:
            self._retire();raise CustodyDenied('NATIVE_TLS_WRITE_DENIED_OR_UNCERTAIN') from None
        finally:
            if type(value) is bytearray:value[:]=b'\0'*len(value)
            if response is not None:response[:]=b'\0'*len(response)

    def close(self):
        if self._closed:return
        try:
            response=self._exchange(4,b'',0)
            response[:]=b'\0'*len(response)
        except CustodyDenied:pass  # Cleanup remains possible after grant expiry/revocation.
        finally:self._retire()
    def __enter__(self):self._current();return self
    def __exit__(self,*_):self.close()
