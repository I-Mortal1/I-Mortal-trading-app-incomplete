"""I_Mortal one-request TLS receiver after approved public attestation exchange.

No listener, certificate/key loader, peer enrollment or production bootstrap.
The reviewed factory must bind the TLS context/key and public exchange to the
attested channel. A context or public binding alone cannot prove that binding.
"""
import hashlib
import socket
import ssl
import struct
import threading
import time
from types import MethodType
from urllib.parse import urlsplit
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json,snapshot_public_json
from .uniswap_enrollment_authority import ProtectedUniswapEnrollmentAuthorization
from .uniswap_enrollment import ProtectedUniswapCredentialStager
from .uniswap_credential_registry import ProtectedUniswapCredentialRegistry


class ProtectedUniswapInputReceiver:
    def __init__(self, *, context, authority, stager, peer_authority, origin, release_digest):
        try:
            if (type(context) is not ssl.SSLContext
                    or type(authority) is not ProtectedUniswapEnrollmentAuthorization
                    or type(stager) is not ProtectedUniswapCredentialStager
                    or type(stager.registry) is not ProtectedUniswapCredentialRegistry
                    or stager.registry.authority is not authority or stager.registry.records is not stager.records
                    or not callable(getattr(peer_authority,'is_current',None))): raise ValueError()
            u=urlsplit(origin)
            if (u.scheme!='https' or not u.hostname or u.username or u.password or u.query
                    or u.fragment or u.path not in ('','/')
                    or u.port is not None and not 1<=u.port<=65535): raise ValueError()
            self.context,self.authority,self.stager,self.peers=context,authority,stager,peer_authority
            self.origin,self.release=origin,hex_digest(release_digest)
            self._monotonic=time.monotonic;self._thread=threading.get_ident()
            self._attempted=False;self._closed=False
            self._objects=(context,authority,stager,peer_authority,self._monotonic,stager.registry,stager.records)
            self._methods=(authority._current,authority._profile,authority.abort,peer_authority.is_current)
            self._pin=(origin,self.release,authority._plan_hash)
            self._profile();authority._current()
        except Exception:
            if type(authority) is ProtectedUniswapEnrollmentAuthorization:
                try: authority.abort()
                except Exception: pass
            raise CustodyDenied('PROTECTED_UNISWAP_RECEIVER_REQUIRED') from None

    def _profile(self):
        objects,methods,pin=self._objects,self._methods,self._pin
        def same(actual,pinned):
            return actual is pinned or (type(actual) is MethodType and type(pinned) is MethodType
                and actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__)
        if (type(objects) is not tuple or len(objects)!=7
                or type(methods) is not tuple or len(methods)!=4
                or type(pin) is not tuple or len(pin)!=3): raise ValueError()
        # Reject active metadata before any equality comparison. These are public
        # identifiers only, not credentials or authorization capabilities.
        expected=snapshot_public_json(list(pin))
        def local_profile():
            if (self._closed is not False or type(self._thread) is not int
                    or threading.get_ident()!=self._thread
                    or self._objects is not objects or self._methods is not methods or self._pin is not pin
                    or type(self.context) is not ssl.SSLContext
                    or type(self.authority) is not ProtectedUniswapEnrollmentAuthorization
                    or type(self.stager) is not ProtectedUniswapCredentialStager
                    or type(self.stager.registry) is not ProtectedUniswapCredentialRegistry
                    or any(a is not b for a,b in zip((self.context,self.authority,self.stager,self.peers,
                        self._monotonic,self.stager.registry,self.stager.records),objects))
                    or not all(same(actual,pinned) for actual,pinned in zip(
                        (self.authority._current,self.authority._profile,self.authority.abort,
                         self.peers.is_current),methods))
                    or snapshot_public_json([self.origin,self.release,self.authority._plan_hash])!=expected
                    or self.context.protocol!=ssl.PROTOCOL_TLS_SERVER
                    or self.context.verify_mode!=ssl.CERT_REQUIRED
                    or self.context.minimum_version<ssl.TLSVersion.TLSv1_3
                    or self.context.keylog_filename is not None): raise ValueError()
        local_profile()
        methods[1]()
        # The parent check may block or rebind receiver state. Recheck before
        # the caller proceeds to credential IO or another protected action.
        local_profile()

    def receive(self, *, connection, binding):
        if threading.get_ident()!=self._thread:
            raise CustodyDenied('UNISWAP_RECEIVER_WORKER_THREAD_REQUIRED')
        key=None;timer=None
        owned_connection=type(connection) is ssl.SSLSocket
        try:
            self._profile()
            if self._attempted: raise ValueError()
            self._attempted=True
            if (not owned_connection or connection.context is not self.context
                    or not connection.server_side or connection.version()!='TLSv1.3'): raise ValueError()
            cert=connection.getpeercert(binary_form=True)
            if type(cert) is not bytes or not cert: raise ValueError()
            peer=hashlib.sha256(cert).hexdigest()
            subject=snapshot_public_json(self.authority._operation['scope']['subject'])
            binding=snapshot_public_json(binding);v=self.authority._authority._verifier
            if (type(binding) is not dict or set(binding)!=
                    {'protocol','origin','policy_digest','workload_digest','release_digest','channel_spki_digest','nonce'}
                    or binding['protocol']!='imortal-attested-channel-v1' or binding['origin']!=self.origin
                    or binding['policy_digest']!=v.policy or binding['workload_digest']!=v.image
                    or binding['release_digest']!=self.release or binding['channel_spki_digest']!=v.channel):
                raise ValueError()
            hex_digest(binding['nonce']);binding_hash=digest(binding)
            started=self.authority._authority._now();tick=self._monotonic()
            if type(tick) is not float: raise ValueError()
            expired=threading.Event();completion=None
            def timeout():
                expired.set()
                try: connection.shutdown(socket.SHUT_RDWR)
                except Exception: pass
                try: ssl.SSLSocket.close(connection)
                except Exception: pass
            timer=threading.Timer(60,timeout);timer.daemon=True;timer.start()
            def guard():
                self._profile()
                now=self.authority._authority._now();end=self._monotonic()
                if (expired.is_set() or type(end) is not float or not 0<=end-tick<60
                        or not 0<=now-started<60 or connection.context is not self.context
                        or connection.version()!='TLSv1.3' or connection.getpeercert(binary_form=True)!=cert
                        or self.peers.is_current(peer,snapshot_public_json(subject),now) is not True): raise ValueError()
                if completion is None:
                    self.authority._current()
                elif self.authority._authority.revalidate_completed(self.authority._operation,
                        result_digest=completion) is not True: raise ValueError()
                if (connection.getpeercert(binary_form=True)!=cert
                        or self.peers.is_current(peer,snapshot_public_json(subject),self.authority._authority._now()) is not True):
                    raise ValueError()
                self._profile()
                end=self._monotonic();now=self.authority._authority._now()
                if (expired.is_set() or type(end) is not float or not 0<=end-tick<60
                        or not 0<=now-started<60): raise ValueError()
                return min(60-(end-tick),60-(now-started))
            def read_into(buffer):
                view=memoryview(buffer)
                try:
                    offset=0
                    while offset<len(buffer):
                        connection.settimeout(guard());n=connection.recv_into(view[offset:])
                        if type(n) is not int or not 0<n<=len(buffer)-offset: raise ValueError()
                        offset+=n;guard()
                finally: view.release()
            guard()  # No frame or credential read before live peer/root checks.
            prefix=bytearray(4);read_into(prefix);size=struct.unpack('!I',prefix)[0]
            if not 0<size<=4096: raise ValueError()
            header=bytearray(size);read_into(header);header=strict_json(header)
            if (type(header) is not dict or set(header)!=
                    {'protocol','intent_ref','plan_digest','binding_digest','api_key_bytes'}
                    or header['protocol']!='imortal-uniswap-input-v1'
                    or header['intent_ref']!=self.authority._plan['intent_ref']
                    or header['plan_digest']!=self.authority._plan_hash
                    or header['binding_digest']!=binding_hash
                    or type(header['api_key_bytes']) is not int or not 1<=header['api_key_bytes']<=4096):
                raise ValueError()
            guard();key=bytearray(header['api_key_bytes']);read_into(key);guard()
            result=ProtectedUniswapEnrollmentAuthorization.stage_input(self.authority,stager=self.stager,api_key=key)
            if (type(result) is not dict or result.get('protocol')!='imortal-uniswap-input-staged-v1'
                    or result.get('plan_digest')!=self.authority._plan_hash
                    or result.get('intent_ref')!=header['intent_ref']
                    or result.get('staged') is not True or result.get('activated') is not False): raise ValueError()
            completion=hex_digest(result['completion_digest']);guard()
            receipt=dict(protocol='imortal-uniswap-input-received-v1',intent_ref=header['intent_ref'],
                         binding_digest=binding_hash,plan_digest=self.authority._plan_hash,
                         completion_digest=completion,staged=True,activated=False)
            data=canonical(receipt);wire=struct.pack('!I',len(data))+data
            view=memoryview(wire)
            try:
                offset=0
                while offset<len(wire):
                    connection.settimeout(guard());n=connection.send(view[offset:])
                    if type(n) is not int or not 0<n<=len(wire)-offset: raise ValueError()
                    offset+=n;guard()
            finally: view.release()
            guard();return receipt
        except Exception:
            try: self._methods[2]()
            except Exception: pass
            raise CustodyDenied('UNISWAP_INPUT_RECEPTION_DENIED_OR_UNCERTAIN') from None
        finally:
            self._closed=True
            if timer is not None: timer.cancel()
            if type(key) is bytearray: key[:]=b'\0'*len(key)
            if owned_connection:
                try: ssl.SSLSocket.close(connection)
                except Exception: pass

    def close(self):
        if threading.get_ident()!=self._thread:
            raise CustodyDenied('UNISWAP_RECEIVER_WORKER_THREAD_REQUIRED')
        try: self._methods[2]()
        finally: self._closed=True
    def __enter__(self): return self
    def __exit__(self,*_): self.close()
