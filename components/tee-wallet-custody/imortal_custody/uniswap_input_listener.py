"""Explicit private, bounded mTLS dispatch; never starts/deploys itself.

The trusted worker factory must select a preapproved operator plan by the actual
authenticated peer, not by client scope/grant fields. No default key or authority.
"""
import hashlib
import ipaddress
import socket
import socketserver
import ssl
import struct
import threading
import time
from .common import CustodyDenied,hex_digest,strict_json,snapshot_public_json
from .uniswap_input_factory import ProtectedUniswapInputFactory


def _context(context):
    if (type(context) is not ssl.SSLContext or context.protocol!=ssl.PROTOCOL_TLS_SERVER
            or context.verify_mode!=ssl.CERT_REQUIRED or context.minimum_version<ssl.TLSVersion.TLSv1_3
            or context.keylog_filename is not None): raise ValueError()


def uniswap_input_server(address, *, context, request_factory, max_connections=4):
    """Returns a bound private server; caller alone may start its serve loop.

    request_factory is a context manager created on the owning worker. It owns
    that worker's grant/journal lifetimes and must yield the exact factory type.
    TLS key/context binding and independent plan enrollment are deployment duties.
    """
    try:
        _context(context)
        if (type(address) is not tuple or len(address)!=2 or type(address[0]) is not str
                or type(address[1]) is not int or not 0<=address[1]<=65535
                or not callable(request_factory) or type(max_connections) is not int
                or not 1<=max_connections<=16): raise ValueError()
        ip=ipaddress.ip_address(address[0])
        if (str(ip)!=address[0] or not (ip.is_private or ip.is_loopback) or ip.is_unspecified
                or ip.is_multicast or ip.is_link_local or '%' in address[0]): raise ValueError()
    except Exception: raise CustodyDenied('EXPLICIT_PRIVATE_UNISWAP_LISTENER_REQUIRED') from None
    class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
        daemon_threads=True;block_on_close=False;allow_reuse_address=False;request_queue_size=4
        address_family=socket.AF_INET6 if ip.version==6 else socket.AF_INET
        def handle_error(self,*_): pass
        def _safe_shutdown(self,connection):
            try:self.shutdown_request(connection)
            except Exception:
                try:connection.close()
                except Exception:pass
        def process_request(self,request,client_address):
            if not self._slots.acquire(blocking=False):self._safe_shutdown(request);return
            try:super().process_request(request,client_address)
            except BaseException:
                try:self._safe_shutdown(request)
                finally:self._slots.release()
                raise
        def process_request_thread(self,request,client_address):
            secured=None;timer=None;expired=threading.Event();started=time.monotonic()
            def timeout():
                expired.set()
                for connection in (secured,request):
                    if connection is not None:
                        try:connection.shutdown(socket.SHUT_RDWR)
                        except Exception:pass
                        try:connection.close()
                        except Exception:pass
            def remaining():
                _context(context)
                elapsed=time.monotonic()-started
                if expired.is_set() or not 0<=elapsed<60: raise ValueError()
                return 60-elapsed
            try:
                timer=threading.Timer(60,timeout);timer.daemon=True;timer.start()
                request.settimeout(min(10,remaining()))
                secured=context.wrap_socket(request,server_side=True,do_handshake_on_connect=False)
                secured.settimeout(min(10,remaining()));secured.do_handshake();remaining()
                cert=secured.getpeercert(binary_form=True)
                if secured.version()!='TLSv1.3' or type(cert) is not bytes or not cert: raise ValueError()
                def read(count):
                    value=bytearray(count);view=memoryview(value)
                    try:
                        offset=0
                        while offset<count:
                            secured.settimeout(remaining());n=secured.recv_into(view[offset:])
                            if type(n) is not int or not 0<n<=count-offset: raise ValueError()
                            offset+=n;remaining()
                    finally:view.release()
                    return value
                size=struct.unpack('!I',read(4))[0]
                if not 0<size<=4096: raise ValueError()
                first=strict_json(read(size))
                if (type(first) is not dict or set(first)!={'protocol','binding'}
                        or first['protocol']!='imortal-uniswap-attestation-request-v1'): raise ValueError()
                binding=first['binding']
                if (type(binding) is not dict or set(binding)!=
                        {'protocol','origin','policy_digest','workload_digest','release_digest','channel_spki_digest','nonce'}
                        or binding['protocol']!='imortal-attested-channel-v1' or type(binding['origin']) is not str):
                    raise ValueError()
                for name in ('policy_digest','workload_digest','release_digest','channel_spki_digest','nonce'):
                    hex_digest(binding[name])
                remaining()
                with request_factory(connection=secured,peer_certificate_sha256=hashlib.sha256(cert).hexdigest(),
                                     binding=snapshot_public_json(binding)) as work:
                    if type(work) is not ProtectedUniswapInputFactory or work.context is not context: raise ValueError()
                    remaining();work.serve(connection=secured,binding=binding,remaining=remaining);remaining()
            except BaseException:
                pass  # Never print provider exceptions, request bodies or credentials on worker threads.
            finally:
                try:
                    if timer is not None:timer.cancel()
                    self._safe_shutdown(secured if secured is not None else request)
                finally:self._slots.release()
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):raise RuntimeError('INTERNAL_UNISWAP_DISPATCH_ONLY')
    server=Server(address,Handler);server._slots=threading.BoundedSemaphore(max_connections)
    return server
