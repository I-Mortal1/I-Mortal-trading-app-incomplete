"""I_Mortal bounded direct mutual TLS; no environment proxy, redirect or retry."""
import hashlib
import ipaddress
import socket
import http.client
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlsplit
from .common import CustodyDenied,canonical,strict_json,hex_digest,snapshot_public_json

LIMIT=16384
CHECKPOINT_REQUEST_SECONDS=10.0

def tls_context(context):
    if not isinstance(context,ssl.SSLContext) or context.verify_mode!=ssl.CERT_REQUIRED or context.minimum_version<ssl.TLSVersion.TLSv1_3:
        raise CustodyDenied('STRICT_MUTUAL_TLS_REQUIRED')

class MutualTlsJsonTransport:
    def __init__(self,endpoint,*,context,server_certificate_sha256,peer_ip=None,max_connections=8):
        try:
            tls_context(context)
            if type(endpoint) is not str or type(peer_ip) is not str or type(server_certificate_sha256) is not str:raise ValueError()
            u=urlsplit(endpoint);ip=ipaddress.ip_address(peer_ip)
            if (not context.check_hostname or u.scheme!='https' or not u.hostname or u.username or u.password
                    or u.query or u.fragment or u.path!='/v1/checkpoint' or u.port is not None and not 1<=u.port<=65535 or str(ip)!=peer_ip
                    or any(ord(c)<33 or ord(c)>126 for c in endpoint)
                    or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved
                    or peer_ip in ('100.100.100.200','fd00:ec2::254','fd20:ce::254')):raise ValueError()
            if isinstance(ip,ipaddress.IPv6Address) and (ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None
                    or ip in ipaddress.ip_network('64:ff9b::/96') or ip in ipaddress.ip_network('64:ff9b:1::/48')):raise ValueError()
            if type(max_connections) is not int or not 1<=max_connections<=32:raise ValueError()
            self.url,self.context,self.pin,self.peer=u,context,hex_digest(server_certificate_sha256),peer_ip
            self._profile=(u,context,self.pin,peer_ip)
            self.slots=threading.BoundedSemaphore(max_connections)
        except Exception:raise CustodyDenied('PINNED_CHECKPOINT_PEER_REQUIRED') from None
    def exchange(self,payload):
        payload=snapshot_public_json(payload);data=canonical(payload)
        if not 0<len(data)<=LIMIT:raise CustodyDenied('CHECKPOINT_REQUEST_TOO_LARGE')
        conn=None;timer=None;sockets=[]
        # Complete internal state allocation before reserving bounded capacity.
        try:expired=threading.Event();cleanup_failed=threading.Event()
        except Exception:raise CustodyDenied('CHECKPOINT_TRANSPORT_UNAVAILABLE') from None
        if not self.slots.acquire(blocking=False):raise CustodyDenied('CHECKPOINT_TRANSPORT_UNAVAILABLE')
        def cancel():
            expired.set()
            for sock in tuple(sockets):
                try:sock.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                except Exception:cleanup_failed.set()
                try:sock.close()
                except Exception:cleanup_failed.set()
        def current():
            tls_context(self.context)
            if not self.context.check_hostname or expired.is_set() or (self.url,self.context,self.pin,self.peer)!=self._profile:raise ValueError()
        try:
            current();timer=threading.Timer(10,cancel);timer.daemon=True;timer.start()
            # Numeric socket.connect avoids DNS/ambient proxy resolution entirely.
            family=socket.AF_INET6 if ':' in self.peer else socket.AF_INET
            raw=socket.socket(family,socket.SOCK_STREAM);sockets.append(raw);raw.settimeout(5)
            raw.connect((self.peer,self.url.port or 443));current()
            secured=self.context.wrap_socket(raw,server_hostname=self.url.hostname);sockets.append(secured);current()
            if hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()!=self.pin:raise ValueError()
            conn=http.client.HTTPSConnection(self.url.hostname,self.url.port or 443,context=self.context,timeout=5)
            conn.auto_open=0;conn.sock=secured
            conn.request('POST','/v1/checkpoint',body=data,headers={'Content-Type':'application/json','Connection':'close'})
            response=conn.getresponse()
            if response.status!=200 or response.getheader('Content-Type')!='application/json':raise ValueError()
            raw_response=response.read(LIMIT+1)
            if len(raw_response)>LIMIT:raise ValueError()
            result=strict_json(raw_response);current()
            if len(canonical(result))>LIMIT:raise ValueError()
            return result
        except Exception:raise CustodyDenied('CHECKPOINT_TRANSPORT_UNCERTAIN') from None
        finally:
            if timer is not None:
                try:timer.cancel()
                except Exception:cleanup_failed.set()
            if conn is not None:
                try:conn.close()
                except Exception:cleanup_failed.set()
            try:cancel()
            except Exception:cleanup_failed.set()
            try:self.slots.release()
            except Exception:cleanup_failed.set()
            if cleanup_failed.is_set():
                raise CustodyDenied('CHECKPOINT_TRANSPORT_UNCERTAIN') from None


def checkpoint_server(address,*,context,protocol,max_connections=16):
    tls_context(context)
    if type(max_connections)is not int or not 1<=max_connections<=128:
        raise CustodyDenied('INVALID_CONNECTION_LIMIT')
    request_scope=threading.local()
    # Allocate admission capacity before constructing/binding a listening server.
    slots=threading.BoundedSemaphore(max_connections)
    class BoundedServer(ThreadingHTTPServer):
        # Acquire before dispatch and perform TLS handshake inside the bounded worker.
        def handle_error(self,request,address):
            pass  # Never log request bodies, exception values, or peer metadata.
        def _retire_request(self,request,how):
            if type(request) is socket.socket:kind=socket.socket
            elif type(request) is ssl.SSLSocket:kind=ssl.SSLSocket
            else:return  # No method/attribute lookup on unknown objects.
            try:kind.shutdown(request,how)
            except Exception:pass
            try:kind.close(request)
            except Exception:pass
        def shutdown_request(self,request):self._retire_request(request,socket.SHUT_WR)
        def _check_request_budget(self):
            current=getattr(request_scope,'current',None)
            if not callable(current):raise CustodyDenied('CHECKPOINT_REQUEST_BUDGET_REQUIRED')
            return current()
        def _release_slot(self):
            try:self.slots.release()
            except Exception:
                raise CustodyDenied('CHECKPOINT_SERVER_CAPACITY_UNCERTAIN') from None
        def process_request(self,request,address):
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(request);return
            try:super().process_request(request,address)
            except BaseException as error:
                try:self.shutdown_request(request)
                finally:self._release_slot()
                if isinstance(error,Exception):
                    raise CustodyDenied('CHECKPOINT_SERVER_DISPATCH_UNCERTAIN') from None
                raise
        def process_request_thread(self,request,address):
            secured=None;timer=None;expired=None;started=None
            def remaining():
                if expired is None or started is None:raise ValueError()
                elapsed=time.monotonic()-started
                if expired.is_set() or not 0<=elapsed<CHECKPOINT_REQUEST_SECONDS:
                    raise CustodyDenied('CHECKPOINT_REQUEST_EXPIRED')
                return min(5,CHECKPOINT_REQUEST_SECONDS-elapsed)
            def timeout():
                expired.set()
                for owned in (secured,request):
                    # SHUT_RDWR wakes reads even when makefile holds an IO ref.
                    self._retire_request(owned,socket.SHUT_RDWR)
            try:
                expired=threading.Event();started=time.monotonic()
                request_scope.current=remaining
                timer=threading.Timer(CHECKPOINT_REQUEST_SECONDS,timeout);timer.daemon=True;timer.start()
                request.settimeout(remaining())
                secured=context.wrap_socket(request,server_side=True)
                secured.settimeout(remaining())
                self.finish_request(secured,address)
                remaining()
            except Exception:pass  # No provider/peer exception text on worker stderr.
            finally:
                if timer is not None:
                    try:timer.cancel()
                    except Exception:pass
                try:
                    self.shutdown_request(secured if secured is not None else request)
                finally:
                    try:
                        if hasattr(request_scope,'current'):del request_scope.current
                    finally:self._release_slot()
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.0'
        def log_message(self,*_):pass
        def version_string(self):return 'I_Mortal'
        def send_error(self,code,message=None,explain=None):
            # Parser/method rejection never reflects peer input or runtime details.
            self.close_connection=True
            try:
                self.server._check_request_budget()
                self.send_response_only(code)
                self.send_header('Content-Length','0');self.send_header('Connection','close');self.end_headers()
            except Exception:pass
        def setup(self):super().setup();self.connection.settimeout(self.server._check_request_budget())
        def do_POST(self):
            response_started=False
            try:
                self.server._check_request_budget()
                if self.path!='/v1/checkpoint' or self.headers.get('Content-Type')!='application/json' or self.headers.get('Transfer-Encoding') is not None or len(self.headers.get_all('Content-Length',[]))!=1 or len(self.headers.get_all('Content-Type',[]))!=1:raise ValueError()
                length=self.headers.get('Content-Length','')
                if not length.isascii() or not length.isdecimal():raise ValueError()
                n=int(length)
                if not 0<n<=LIMIT:raise ValueError()
                self.connection.settimeout(self.server._check_request_budget())
                data=self.rfile.read(n)
                if len(data)!=n:raise ValueError()
                value=strict_json(data);self.server._check_request_budget()
                fingerprint=hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
                self.server._check_request_budget()
                result=protocol.handle(value,fingerprint);self.server._check_request_budget()
                wire=canonical(result)
                if len(wire)>LIMIT:raise ValueError()
                self.server._check_request_budget();response_started=True
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(wire)));self.end_headers();self.wfile.write(wire)
            except Exception:
                if not response_started:
                    try:self.send_response(503);self.send_header('Content-Length','0');self.end_headers()
                    except Exception:pass
    server=BoundedServer(address,Handler);server.daemon_threads=True
    server.slots=slots
    return server
