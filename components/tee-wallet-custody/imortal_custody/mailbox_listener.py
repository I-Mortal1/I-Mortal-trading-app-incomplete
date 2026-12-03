"""Bounded internal mTLS mailbox listener; explicit protected factory required.

No key loading, default address, quote fixture, approving authority or activation.
The factory owns same-worker journals and independently enrolled operator plans.
"""
from copy import deepcopy
import hashlib
import ipaddress
import socket
import socketserver
import ssl
import struct
import threading
import time
from .common import CustodyDenied,canonical,digest,strict_json,hex_digest
from .google_snp_channel import GoogleSnpChannelVerifier
from .release_status import SignedChannelReleaseAuthority
from .mailbox_receiver import ProtectedMailboxInputReceiver
from .titan_composition import ProtectedTitanMailComposition


def _context(context):
    if (type(context) is not ssl.SSLContext or context.protocol!=ssl.PROTOCOL_TLS_SERVER
            or context.verify_mode!=ssl.CERT_REQUIRED
            or context.minimum_version<ssl.TLSVersion.TLSv1_3):raise ValueError()


class ProtectedMailboxListenerRequest:
    def __init__(self,*,receiver,composition,channel_adapter):
        try:
            if (type(receiver) is not ProtectedMailboxInputReceiver
                    or type(composition) is not ProtectedTitanMailComposition
                    or type(channel_adapter) is not GoogleSnpChannelVerifier
                    or type(channel_adapter.release_authority) is not SignedChannelReleaseAuthority
                    or composition._authority is not receiver.authority
                    or channel_adapter.verifier is not receiver.authority._authority._verifier
                    or channel_adapter.origin!=receiver.origin or channel_adapter.release!=receiver.release):raise ValueError()
            self.receiver,self.composition,self.adapter=receiver,composition,channel_adapter
            self.collector=receiver.authority._authority._collector
            self._objects=(receiver,composition,channel_adapter,self.collector)
            self._methods=(receiver.receive,receiver.complete,receiver.close,self.collector.collect,channel_adapter.verify)
            self._attempted=False;self._result=None
            self._profile()
        except Exception:
            if type(receiver) is ProtectedMailboxInputReceiver:
                try:receiver.close()
                except Exception:pass
            raise CustodyDenied('PROTECTED_MAIL_LISTENER_REQUEST_REQUIRED') from None

    def _profile(self):
        r=self.receiver
        if (any(a is not b for a,b in zip((r,self.composition,self.adapter,self.collector),self._objects))
                or (r.receive,r.complete,r.close,self.collector.collect,self.adapter.verify)!=self._methods
                or self.composition._authority is not r.authority
                or r.authority._authority._collector is not self.collector
                or self.adapter.verifier is not r.authority._authority._verifier
                or self.adapter.origin!=r.origin or self.adapter.release!=r.release):raise ValueError()
        r._profile();self.adapter._profile();self.adapter.release_authority._profile()

    def serve(self,*,connection,binding,remaining):
        try:
            self._profile()
            if self._attempted or not callable(remaining):raise ValueError()
            self._attempted=True;r=self.receiver
            if (type(connection) is not ssl.SSLSocket or connection.context is not r.context
                    or not connection.server_side or connection.version()!='TLSv1.3'):raise ValueError()
            peer=connection.getpeercert(binary_form=True)
            if not peer:raise ValueError()
            r._peer=hashlib.sha256(peer).hexdigest();r._current();remaining()
            binding=deepcopy(binding);inner=self.adapter.request_binding(binding)
            gate=r.authority._authority;issued=gate._now()
            token=deepcopy(self.collector.collect(binding=deepcopy(inner),issued_at=issued,now=issued))
            self._profile();remaining();r._current();remaining()
            verified=self.adapter.verify(token,binding,now=gate._now(),issued_at=issued)
            self._profile();remaining();r._current();remaining()
            if verified['binding_digest']!=digest(binding):raise ValueError()
            data=canonical(dict(protocol='imortal-mailbox-attestation-response-v1',token=token))
            if not 0<len(data)<=4*1024*1024+1024:raise ValueError()
            view=memoryview(struct.pack('!I',len(data))+data)
            try:
                offset=0
                while offset<len(view):
                    connection.settimeout(remaining());n=connection.send(view[offset:])
                    if type(n) is not int or n<=0:raise ValueError()
                    offset+=n;remaining()
            finally:view.release()
            r.receive(connection=connection,binding=binding);remaining()
            self._result=r.complete(composition=self.composition);remaining()
            return deepcopy(self._result)  # Internal result; never a new wire response.
        except Exception:raise CustodyDenied('PROTECTED_MAIL_LISTENER_REQUEST_DENIED_OR_UNCERTAIN') from None

    def close(self):self._methods[2]()
    def __enter__(self):self._profile();return self
    def __exit__(self,*_):self.close()


def mailbox_input_server(address,*,context,request_factory,max_connections=4):
    """Creates an unstarted explicit private/loopback listener, never deploys it."""
    try:
        _context(context)
        if (type(address) is not tuple or len(address)!=2 or type(address[1]) is not int
                or not 0<=address[1]<=65535 or not callable(request_factory)
                or type(max_connections) is not int or not 1<=max_connections<=16):raise ValueError()
        ip=ipaddress.ip_address(address[0])
        if (str(ip)!=address[0] or not (ip.is_private or ip.is_loopback)
                or ip.is_unspecified or ip.is_multicast or ip.is_link_local or '%' in address[0]):raise ValueError()
    except Exception:raise CustodyDenied('EXPLICIT_PRIVATE_MAIL_LISTENER_REQUIRED') from None
    class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
        daemon_threads=True;block_on_close=False;allow_reuse_address=False;request_queue_size=4
        address_family=socket.AF_INET6 if ip.version==6 else socket.AF_INET
        def handle_error(self,*_):pass
        def _safe_shutdown(self,request):
            try:self.shutdown_request(request)
            except Exception:
                try:request.close()
                except Exception:pass
        def process_request(self,request,client_address):
            if not self._slots.acquire(blocking=False):self._safe_shutdown(request);return
            try:super().process_request(request,client_address)
            except BaseException as error:
                try:self._safe_shutdown(request)
                finally:self._slots.release()
                if not isinstance(error,Exception):raise
        def process_request_thread(self,request,client_address):
            secured=None;timer=None;expired=threading.Event();start=time.monotonic()
            def timeout():
                expired.set()
                for s in (secured,request):
                    if s is not None:
                        try:s.shutdown(socket.SHUT_RDWR)
                        except Exception:pass
                        try:s.close()
                        except Exception:pass
            def remaining():
                _context(context)
                value=60-(time.monotonic()-start)
                if expired.is_set() or not 0<value<=60:raise ValueError()
                return value
            try:
                timer=threading.Timer(60,timeout);timer.daemon=True;timer.start()
                _context(context);request.settimeout(min(10,remaining()))
                secured=context.wrap_socket(request,server_side=True,do_handshake_on_connect=False)
                secured.settimeout(min(10,remaining()));secured.do_handshake();remaining()
                cert=secured.getpeercert(binary_form=True)
                if secured.version()!='TLSv1.3' or not cert:raise ValueError()
                def read(count):
                    result=bytearray()
                    while len(result)<count:
                        secured.settimeout(remaining());part=secured.recv(count-len(result))
                        if not part:raise ValueError()
                        result.extend(part);remaining()
                    return result
                size=struct.unpack('!I',read(4))[0]
                if not 0<size<=65536:raise ValueError()
                first=strict_json(read(size))
                if (type(first) is not dict or set(first)!={'protocol','binding'}
                        or first['protocol']!='imortal-mailbox-attestation-request-v1'):raise ValueError()
                binding=first['binding']
                if (type(binding) is not dict or set(binding)!={'protocol','origin','policy_digest','workload_digest','release_digest','channel_spki_digest','nonce'}
                        or binding['protocol']!='imortal-attested-channel-v1' or type(binding['origin']) is not str):raise ValueError()
                for k in ('policy_digest','workload_digest','release_digest','channel_spki_digest','nonce'):hex_digest(binding[k])
                remaining()
                # Factory must resolve an independently preauthorized operator
                # plan, NOT construct authority from these public binding fields.
                with request_factory(connection=secured,peer_certificate_sha256=hashlib.sha256(cert).hexdigest(),binding=deepcopy(binding)) as work:
                    if type(work) is not ProtectedMailboxListenerRequest:raise ValueError()
                    remaining();work.serve(connection=secured,binding=binding,remaining=remaining);remaining()
            except Exception:pass  # No bodies, credentials, identities or exception values logged.
            finally:
                try:
                    if timer is not None:timer.cancel()
                    self._safe_shutdown(secured if secured is not None else request)
                finally:self._slots.release()
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):raise RuntimeError('INTERNAL_DISPATCH_ONLY')
    server=Server(address,Handler);server._slots=threading.BoundedSemaphore(max_connections)
    return server
