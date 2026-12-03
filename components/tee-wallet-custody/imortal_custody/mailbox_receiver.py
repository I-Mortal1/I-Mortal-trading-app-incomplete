"""Request-owned protected mailbox receiver after the public proof exchange.

No listener, quote issuer, accepting peer authority or production bootstrap.
Create/use/close on one worker thread with its root journal and TLS connection.
"""
from copy import deepcopy
import hashlib
import socket
import ssl
import struct
import threading
import time
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json
from .titan_authority import ProtectedTitanRootAuthorization
from .titan_inputs import ProtectedTitanMailboxInputs
from .titan_composition import ProtectedTitanMailComposition


class ProtectedMailboxInputReceiver:
    def __init__(self,*,context,authority,inputs,peer_authority,origin,release_digest):
        try:
            if (type(context) is not ssl.SSLContext or type(authority) is not ProtectedTitanRootAuthorization
                    or type(inputs) is not ProtectedTitanMailboxInputs
                    or not callable(getattr(peer_authority,'is_current',None))):raise ValueError()
            from urllib.parse import urlsplit
            u=urlsplit(origin)
            if (u.scheme!='https' or not u.hostname or u.username or u.password or u.query
                    or u.fragment or u.path not in ('','/') or u.port is not None and not 1<=u.port<=65535):raise ValueError()
            self.context,self.authority,self.inputs,self.peers=context,authority,inputs,peer_authority
            self.origin,self.release=origin,hex_digest(release_digest)
            self._monotonic=time.monotonic
            self._thread=threading.get_ident();self._reference=None;self._peer=None
            self._attempted=False;self._completed=False;self._closed=False
            self._objects=(context,authority,inputs,peer_authority,self._monotonic)
            self._methods=(authority.authorize_mailbox,authority.abort,inputs.stage,inputs.discard,
                           peer_authority.is_current)
            self._pin=(origin,self.release,authority._plan_hash)
            self._profile();ProtectedTitanMailboxInputs._authorize(authority)
        except Exception:
            if type(authority) is ProtectedTitanRootAuthorization:
                try:authority.abort()
                except Exception:pass
            raise CustodyDenied('PROTECTED_MAIL_RECEIVER_COMPOSITION_REQUIRED') from None

    def _profile(self):
        if (self._closed or threading.get_ident()!=self._thread
                or any(a is not b for a,b in zip((self.context,self.authority,self.inputs,self.peers,self._monotonic),self._objects))
                or (self.authority.authorize_mailbox,self.authority.abort,self.inputs.stage,self.inputs.discard,self.peers.is_current)!=self._methods
                or (self.origin,self.release,self.authority._plan_hash)!=self._pin
                or self.context.protocol!=ssl.PROTOCOL_TLS_SERVER or self.context.verify_mode!=ssl.CERT_REQUIRED
                or self.context.minimum_version<ssl.TLSVersion.TLSv1_3):raise ValueError()
        self.authority._profile()

    def _peer_current(self):
        self._profile()
        subject=deepcopy(self.authority._operation['scope']['subject'])
        now=self.authority._authority._now()
        if self._peer is None or self.peers.is_current(self._peer,subject,now) is not True:raise ValueError()
        self._profile()

    def _current(self):
        self._peer_current();ProtectedTitanMailboxInputs._authorize(self.authority);self._peer_current()

    def _discard(self):
        reference=self._reference;self._reference=None
        if reference is not None:
            # Pinned cleanup can still wipe after profile or authorization loss.
            try:self._methods[3](authority=self._objects[1],reference=reference)
            except Exception:pass

    def receive(self,*,connection,binding):
        if threading.get_ident()!=self._thread:raise CustodyDenied('MAIL_RECEIVER_WORKER_THREAD_REQUIRED')
        password=None;timer=None
        try:
            self._profile()
            if self._attempted:raise ValueError()
            self._attempted=True
            if (type(connection) is not ssl.SSLSocket or connection.context is not self.context
                    or not connection.server_side or connection.version()!='TLSv1.3'):raise ValueError()
            cert=connection.getpeercert(binary_form=True)
            if type(cert) is not bytes or not cert:raise ValueError()
            self._peer=hashlib.sha256(cert).hexdigest()
            self._current()
            binding=deepcopy(binding);v=self.authority._authority._verifier
            if (type(binding) is not dict or set(binding)!={'protocol','origin','policy_digest','workload_digest','release_digest','channel_spki_digest','nonce'}
                    or binding['protocol']!='imortal-attested-channel-v1' or binding['origin']!=self.origin
                    or binding['policy_digest']!=v.policy or binding['workload_digest']!=v.image
                    or binding['release_digest']!=self.release or binding['channel_spki_digest']!=v.channel):raise ValueError()
            hex_digest(binding['nonce']);binding_hash=digest(binding)
            start=self.authority._authority._now();tick=self._monotonic();expired=threading.Event()
            def timeout():
                expired.set()
                try:connection.shutdown(socket.SHUT_RDWR)
                except Exception:pass
                try:connection.close()
                except Exception:pass
            timer=threading.Timer(60,timeout);timer.daemon=True;timer.start()
            def guard():
                self._profile();now=self.authority._authority._now();end=self._monotonic()
                if (expired.is_set() or type(end) is not float or not 0<=end-tick<60
                        or not 0<=now-start<60 or connection.context is not self.context
                        or connection.version()!='TLSv1.3' or connection.getpeercert(binary_form=True)!=cert):raise ValueError()
                return min(60-(end-tick),60-(now-start))
            def read_into(buffer):
                view=memoryview(buffer)
                try:
                    offset=0
                    while offset<len(buffer):
                        connection.settimeout(guard());n=connection.recv_into(view[offset:])
                        if type(n) is not int or n<=0:raise ValueError()
                        offset+=n;guard()
                finally:view.release()
            prefix=bytearray(4);read_into(prefix);length=struct.unpack('!I',prefix)[0]
            if not 0<length<=65536:raise ValueError()
            header=bytearray(length);read_into(header);header=strict_json(header)
            if (type(header) is not dict or set(header)!={'protocol','intent_ref','binding_digest','password_bytes'}
                    or header['protocol']!='imortal-mailbox-input-v1'
                    or header['intent_ref']!=self.authority._plan['intent_ref'] or header['binding_digest']!=binding_hash
                    or type(header['password_bytes']) is not int or not 1<=header['password_bytes']<=512):raise ValueError()
            self._current();guard()  # No secret read before exact live authorization.
            password=bytearray(header['password_bytes']);read_into(password)
            self._current();guard()
            self._reference=self.inputs.stage(authority=self.authority,password=password)
            self._current();guard()
            receipt=dict(protocol='imortal-mailbox-input-received-v1',intent_ref=header['intent_ref'],binding_digest=binding_hash)
            data=canonical(receipt);wire=struct.pack('!I',len(data))+data
            view=memoryview(wire)
            try:
                offset=0
                while offset<len(wire):
                    connection.settimeout(guard());n=connection.send(view[offset:])
                    if type(n) is not int or n<=0:raise ValueError()
                    offset+=n;guard()
            finally:view.release()
            self._current();guard()
            return dict(receipt)  # Staged input only; private handle stays internal.
        except Exception:
            self._discard()
            try:self._methods[1]()
            except Exception:pass
            try:connection.close()
            except Exception:pass
            raise CustodyDenied('PROTECTED_MAIL_INPUT_RECEPTION_DENIED_OR_UNCERTAIN') from None
        finally:
            if timer is not None:timer.cancel()
            if type(password) is bytearray:password[:]=b'\0'*len(password)

    def complete(self,*,composition):
        if threading.get_ident()!=self._thread:raise CustodyDenied('MAIL_RECEIVER_WORKER_THREAD_REQUIRED')
        try:
            self._current()
            if (not self._attempted or self._completed or self._reference is None
                    or type(composition) is not ProtectedTitanMailComposition
                    or composition._authority is not self.authority):raise ValueError()
            reference=self._reference;self._completed=True
            result=composition.enroll_input(inputs=self.inputs,reference=reference,authorize=self._current)
            self._reference=None
            self._peer_current()
            if type(result) is not dict or result.get('enrollment_admitted') is not True:raise ValueError()
            return result
        except Exception:
            self._discard()
            try:self._methods[1]()
            except Exception:pass
            raise CustodyDenied('PROTECTED_MAIL_INPUT_COMPLETION_DENIED_OR_UNCERTAIN') from None

    def close(self):
        if threading.get_ident()!=self._thread:raise CustodyDenied('MAIL_RECEIVER_WORKER_THREAD_REQUIRED')
        self._discard()
        if not self._completed:
            try:self._methods[1]()
            except Exception:pass
        self._closed=True

    def __enter__(self):return self
    def __exit__(self,*_):self.close()
