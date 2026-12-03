"""Owned inherited Linux backend IPC; no listener, path, process launch or keys."""
import array
import math
import os
import secrets
import socket
import stat
import struct
import sys
import threading
import time
from imortal_custody.common import CustodyDenied

class RegistryIPCExchange:
    """Bounded raw-receipt exchange; signatures must still be independently verified."""
    __slots__=('_invoke','_retire')
    def __init__(self,*,channel,peer_pid,peer_uid,creator_pid,creator_uid):
        try:
            if (sys.platform!='linux' or os.geteuid()==0 or type(channel) is not socket.socket
                or any(type(n) is not int for n in (peer_pid,peer_uid,creator_pid,creator_uid))
                or not 0<peer_pid<2**31 or not 0<creator_pid<2**31
                or not 0<peer_uid<2**32 or not 0<creator_uid<2**32):raise ValueError()
            # Pin this owned kernel socket instance, not merely the descriptor
            # number or creator identity. No remote receipt supplies this pin.
            original=os.fstat(channel.fileno())
            if not stat.S_ISSOCK(original.st_mode):raise ValueError()
            identity=(original.st_dev,original.st_ino)
            retired=False;lock=threading.Lock();count=0
            def retire():
                nonlocal retired
                retired=True;channel.close()
            def _peer():
                current=os.fstat(channel.fileno())
                if not stat.S_ISSOCK(current.st_mode) or (current.st_dev,current.st_ino)!=identity:raise ValueError()
                if (retired or channel.fileno()<3 or channel.family!=socket.AF_UNIX or channel.get_inheritable()
                    or channel.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_SEQPACKET
                    or channel.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=0
                    or channel.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)!=1):raise ValueError()
                pid,uid,_=struct.unpack('iII',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                if pid!=creator_pid or uid!=creator_uid:raise ValueError()
                channel.getpeername()
            _peer()
            def invoke(wire):
                nonlocal count
                if not lock.acquire(blocking=False):raise CustodyDenied('REGISTRY_IPC_DENIED_OR_UNCERTAIN')
                try:
                    _peer()
                    if count>=512 or type(wire) is not bytes or not 1<=len(wire)<=4096:raise ValueError()
                    count+=1;started=time.monotonic()
                    if type(started) not in (int,float) or not math.isfinite(started) or started<0:raise ValueError()
                    previous=started;nonce=secrets.token_bytes(16)
                    if nonce==bytes(16):raise ValueError()
                    packet=b'IMRKQ001'+nonce+struct.pack('!I',len(wire))+wire
                    def _remaining():
                        nonlocal previous
                        current=time.monotonic()
                        if type(current) not in (int,float) or not math.isfinite(current) or current<previous:raise ValueError()
                        remaining=5-(current-started)
                        if not 0<remaining<=5:raise ValueError()
                        previous=current
                        channel.settimeout(remaining)
                    _remaining()
                    if channel.sendmsg([packet])!=len(packet):raise ValueError()
                    _remaining()
                    data,ancillary,flags,_=channel.recvmsg(16413,256,socket.MSG_CMSG_CLOEXEC)
                    valid=True;credentials=0
                    for level,kind,value in ancillary:
                        if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS:
                            rights=array.array('i');rights.frombytes(value[:len(value)//rights.itemsize*rights.itemsize])
                            for fd in rights:
                                try:os.close(fd)
                                except OSError:pass
                            valid=False
                        elif level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS:
                            credentials+=1
                            if len(value)!=12:valid=False
                            else:
                                pid,uid,_=struct.unpack('iII',value)
                                if pid!=peer_pid or uid!=peer_uid:valid=False
                        else:valid=False
                    if (not valid or credentials!=1 or flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC)
                        or not 29<=len(data)<=16412 or data[:8]!=b'IMRKR001' or data[8:24]!=nonce
                        or struct.unpack('!I',data[24:28])[0]!=len(data)-28):raise ValueError()
                    _remaining();_peer();return data[28:]
                except Exception:
                    retire();raise CustodyDenied('REGISTRY_IPC_DENIED_OR_UNCERTAIN') from None
                finally:lock.release()
            self._invoke=invoke;self._retire=retire
        except Exception:
            if type(channel) is socket.socket:channel.close()
            raise CustodyDenied('REGISTRY_IPC_ENROLLMENT_REQUIRED') from None
    def __call__(self,wire):return self._invoke(wire)
    def close(self):self._retire()
