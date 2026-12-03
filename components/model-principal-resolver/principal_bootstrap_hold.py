"""Trusted one-attempt FD5 public projection host; never an app/model tool.

Expected claim, socket/creator/writer pins and all ports come independently from
the measured bootstrap. Local discovery is not enrollment. No loops, reconnect,
endpoint/path/env/code selection, bearer tokens or key bytes on this wire.
External pidfd/whole-host supervision must bound trusted callbacks.
"""
import array
import hashlib
import time
import hmac
import os
import socket
import struct
import threading
from imortal_custody.common import CustodyDenied
from imortal_model_principal import ProtectedModelPrincipalResolver
from imortal_principal_projection import issue_projection

_OWNER=os.getpid()
_THREAD=threading.get_ident()
_LOCK=threading.Lock()
_USED=False
REQUEST_MAGIC=b'IMBQ0001'
RESPONSE_MAGIC=b'IMPB0001'

def _ancillary(items):
    credentials=[];rights=False;bad=False
    for level,kind,data in items:
        if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS:
            rights=True;values=array.array('i')
            values.frombytes(data[:len(data)//values.itemsize*values.itemsize])
            for fd in values:
                try:os.close(fd)
                except OSError:bad=True
        elif level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS and len(data)==12:
            credentials.append(struct.unpack('3i',data))
        else:bad=True
    return credentials,rights or bad

def _clear_queue(channel):
    try:
        data,items,flags,_=channel.recvmsg(1,256,socket.MSG_PEEK|socket.MSG_DONTWAIT|socket.MSG_CMSG_CLOEXEC)
    except BlockingIOError:return True
    credentials,bad=_ancillary(items)
    # A zero-byte queued datagram has credentials; clean EOF has none.
    return not data and not items and not flags&~(socket.MSG_CMSG_CLOEXEC|socket.MSG_EOR) and not bad and not credentials

def serve_principal_bootstrap_once(*, expected_claim,expected_socket,expected_creator,expected_writer,
                         resolver,sign_receipt,authorize,channel_current,clock):
    global _USED
    if os.getpid()!=_OWNER or threading.get_ident()!=_THREAD:
        raise CustodyDenied('MODEL_PRINCIPAL_REQUEST_DENIED')
    with _LOCK:
        if _USED:raise CustodyDenied('MODEL_PRINCIPAL_REQUEST_DENIED')
        _USED=True
    channel=None
    try:
        if (type(expected_claim) is not bytes or len(expected_claim)!=352
            or type(expected_socket) is not tuple or len(expected_socket)!=2
            or any(type(v) is not int or v<=0 for v in expected_socket)
            or type(resolver) is not ProtectedModelPrincipalResolver
            or not all(callable(v) for v in [sign_receipt,authorize,channel_current,clock])):raise ValueError()
        for peer in [expected_creator,expected_writer]:
            if type(peer) is not tuple or len(peer)!=3 or any(type(v) is not int or v<=0 for v in peer):raise ValueError()
        channel=socket.socket(fileno=5);os.set_inheritable(5,False)
        def current():
            st=os.fstat(5)
            if ((st.st_dev,st.st_ino)!=expected_socket or channel.family!=socket.AF_UNIX
                or channel.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_SEQPACKET
                or channel.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)!=1
                or struct.unpack('3i',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))!=expected_creator
                or channel_current(expected_claim,expected_creator,expected_writer) is not True
                or authorize() is not True):raise ValueError()
            channel.getpeername()
            after=os.fstat(5)
            if ((after.st_dev,after.st_ino)!=expected_socket
                or channel.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_SEQPACKET
                or channel.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)!=1
                or struct.unpack('3i',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))!=expected_creator):raise ValueError()
            return True
        current()
        data,items,flags,_=channel.recvmsg(361,256,socket.MSG_DONTWAIT|socket.MSG_CMSG_CLOEXEC)
        credentials,bad=_ancillary(items)
        if (bad or flags&~(socket.MSG_CMSG_CLOEXEC|socket.MSG_EOR) or credentials!=[expected_writer] or len(data)!=360
            or data[:8]!=REQUEST_MAGIC or not hmac.compare_digest(data[8:],expected_claim)
            or not _clear_queue(channel)):raise ValueError()
        current()
        projection=issue_projection(native_claim=expected_claim,resolver=resolver,sign_receipt=sign_receipt,authorize=current,clock=clock)
        current()
        if type(projection) is not bytes or len(projection)!=1296 or not _clear_queue(channel):raise ValueError()
        if channel.send(RESPONSE_MAGIC+hashlib.sha256(expected_claim).digest()+projection,socket.MSG_DONTWAIT|socket.MSG_NOSIGNAL)!=1336:raise ValueError()
        # A sent response can never authorize retry, refund or native admission.
        return True
    except Exception:
        raise CustodyDenied('MODEL_PRINCIPAL_REQUEST_DENIED') from None
    finally:
        if channel is not None:channel.close()
        else:
            try:os.close(5)
            except OSError:pass


def run_principal_bootstrap_role(**arguments):
    """One publication, then remain alive for peer-safe supervised retirement.

    No more requests or authority are issued during hold. External supervision
    must bound blocked callbacks and the whole group; this local cap is not a
    substitute. Expiry fails closed and never retries an uncertain publication.
    """
    if os.getpid()!=_OWNER or threading.get_ident()!=_THREAD:
        raise CustodyDenied('MODEL_PRINCIPAL_REQUEST_DENIED')
    retained=None
    try:
        # Private non-inheritable duplicate keeps the peer connected during hold.
        # serve_once still owns/closes fixed FD5; no further request is served.
        retained=os.dup(5)
        os.set_inheritable(retained,False)
        deadline=time.monotonic()+15
        serve_principal_bootstrap_once(**arguments)
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:raise CustodyDenied('MODEL_PRINCIPAL_HOLD_EXPIRED')
            time.sleep(min(.05,remaining))
    except OSError:
        raise CustodyDenied('MODEL_PRINCIPAL_REQUEST_DENIED') from None
    finally:
        if retained is not None:os.close(retained)
