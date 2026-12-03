"""Pinned, bounded TLS 1.3 transport for public channel-status receipts only.

No certificate/key loader, enrollment, TLS fallback or deployment. Production
context/key provenance and immutable service composition require acceptance.
"""
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import ipaddress
import math
import re
import socket
import ssl
import threading
from urllib.parse import urlsplit
from .common import CustodyDenied,canonical,strict_json,hex_digest
from .channel_status_service import ChannelReleaseStatusProtocol,_request

PATH='/v1/channel-release-status'
LIMIT=16384


def _context(context,client):
    if (type(context) is not ssl.SSLContext or context.verify_mode!=ssl.CERT_REQUIRED
            or context.minimum_version<ssl.TLSVersion.TLSv1_3
            or context.protocol!=(ssl.PROTOCOL_TLS_CLIENT if client else ssl.PROTOCOL_TLS_SERVER)
            or client and not context.check_hostname):raise ValueError()


class ChannelStatusTlsTransport:
    def __init__(self,*,endpoint,peer_ip,context,server_certificate_sha256):
        try:
            _context(context,True)
            if type(endpoint) is not str or type(peer_ip) is not str or type(server_certificate_sha256) is not str:raise ValueError()
            url=urlsplit(endpoint);ip=ipaddress.ip_address(peer_ip)
            if (url.scheme!='https' or not url.hostname or url.username or url.password
                    or url.path!=PATH or url.query or url.fragment
                    or any(ord(c)<33 or ord(c)>126 for c in endpoint)
                    or ip.is_unspecified or ip.is_multicast or '%' in peer_ip or str(ip)!=peer_ip):raise ValueError()
            self.context,self.host,self.port=context,url.hostname,url.port or 443
            self.ip,self.pin=peer_ip,hex_digest(server_certificate_sha256)
            self._profile=(context,self.host,self.port,self.ip,self.pin)
        except Exception:raise CustodyDenied('PINNED_CHANNEL_STATUS_TLS_REQUIRED') from None

    def _check(self):
        _context(self.context,True)
        if (self.context is not self._profile[0] or type(self.host) is not str or type(self.port) is not int
                or type(self.ip) is not str or type(self.pin) is not str
                or (self.context,self.host,self.port,self.ip,self.pin)!=self._profile):raise ValueError()

    def exchange(self,payload):
        connection=None;timer=None;sockets=[]
        try:
            self._check();data=canonical(_request(payload))
            if not 0<len(data)<=LIMIT:raise ValueError()
            expired=threading.Event()
            def cancel():
                expired.set()
                for sock in tuple(sockets):
                    try:sock.shutdown(socket.SHUT_RDWR)
                    except OSError:pass
                    try:sock.close()
                    except OSError:pass
            timer=threading.Timer(10,cancel);timer.daemon=True;timer.start()
            # Numeric destination only, while hostname verification/SNI use the
            # independently configured endpoint. No proxy, DNS, redirect or retry.
            raw=socket.create_connection((self.ip,self.port),timeout=5);sockets.append(raw)
            if expired.is_set():raise ValueError()
            secured=self.context.wrap_socket(raw,server_hostname=self.host);sockets.append(secured)
            self._check()
            if (expired.is_set() or secured.version()!='TLSv1.3'
                    or hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()!=self.pin):raise ValueError()
            connection=http.client.HTTPSConnection(self.host,self.port,context=self.context,timeout=5)
            connection.sock=secured
            connection.request('POST',PATH,body=data,headers={'Content-Type':'application/json','Connection':'close'})
            response=connection.getresponse()
            if (response.status!=200 or response.getheader('Content-Type')!='application/json'
                    or len(response.headers.get_all('Content-Type',[]))!=1
                    or len(response.headers.get_all('Content-Length',[]))!=1
                    or response.getheader('Transfer-Encoding') is not None
                    or response.getheader('Content-Encoding') is not None):raise ValueError()
            length=response.getheader('Content-Length','')
            if not re.fullmatch(r'[1-9][0-9]{0,4}',length) or int(length)>LIMIT:raise ValueError()
            result=response.read(LIMIT+1);self._check()
            if expired.is_set() or len(result)!=int(length):raise ValueError()
            return strict_json(result)
        except Exception:raise CustodyDenied('CHANNEL_STATUS_TLS_DENIED_OR_UNCERTAIN') from None
        finally:
            if timer is not None:timer.cancel()
            if connection is not None:connection.close()
            for sock in sockets:
                try:sock.close()
                except OSError:pass


def channel_status_server(address,*,context,protocol_factory,peer_fingerprints,max_connections=8,deadline_seconds=10):
    try:
        _context(context,False)
        if (not callable(protocol_factory) or type(peer_fingerprints) is not frozenset or not peer_fingerprints
                or type(max_connections) is not int or not 1<=max_connections<=32
                or type(deadline_seconds) not in (int,float) or not math.isfinite(deadline_seconds)
                or not 1<=deadline_seconds<=10):raise ValueError()
        for peer in peer_fingerprints:
            if type(peer) is not str:raise ValueError()
            hex_digest(peer)
    except Exception:raise CustodyDenied('AUTHENTICATED_CHANNEL_STATUS_SERVER_REQUIRED') from None
    class Server(ThreadingHTTPServer):
        daemon_threads=True
        def handle_error(self,*_):pass
        def process_request(self,request,address):
            if not self.slots.acquire(blocking=False):self.shutdown_request(request);return
            try:super().process_request(request,address)
            except BaseException:self.slots.release();raise
        def process_request_thread(self,request,address):
            secured=None;sockets=[request]
            def cancel():
                for sock in tuple(sockets):
                    try:sock.shutdown(socket.SHUT_RDWR)
                    except OSError:pass
                    try:sock.close()
                    except OSError:pass
            timer=threading.Timer(deadline_seconds,cancel);timer.daemon=True;timer.start()
            try:
                _context(context,False);request.settimeout(5)
                secured=context.wrap_socket(request,server_side=True)
                sockets.append(secured)
                if secured.version()!='TLSv1.3':raise ValueError()
                super().process_request_thread(secured,address)
            except Exception:self.shutdown_request(secured if secured is not None else request)
            finally:timer.cancel();self.slots.release()
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.0'
        def log_message(self,*_):pass
        def version_string(self):return 'I-Mortal'
        def send_error(self,*_,**__):
            self.close_connection=True;self.send_response(503)
            self.send_header('Content-Length','0');self.send_header('Cache-Control','no-store');self.end_headers()
        def do_POST(self):
            try:
                _context(context,False)
                peer=self.connection.getpeercert(binary_form=True)
                if not peer or hashlib.sha256(peer).hexdigest() not in peer_fingerprints:raise ValueError()
                if (self.path!=PATH or self.headers.get('Content-Type')!='application/json'
                        or len(self.headers.get_all('Content-Type',[]))!=1
                        or len(self.headers.get_all('Content-Length',[]))!=1
                        or self.headers.get('Transfer-Encoding') is not None
                        or self.headers.get('Content-Encoding') is not None):raise ValueError()
                length=self.headers.get('Content-Length','')
                if not re.fullmatch(r'[1-9][0-9]{0,4}',length) or int(length)>LIMIT:raise ValueError()
                wire=self.rfile.read(int(length))
                if len(wire)!=int(length):raise ValueError()
                body=strict_json(wire)
                # Journals and their service context are owned by this worker.
                with protocol_factory() as protocol:
                    if type(protocol) is not ChannelReleaseStatusProtocol:raise ValueError()
                    result=protocol.handle(body,hashlib.sha256(peer).hexdigest())
                wire=canonical(result)
                if not 0<len(wire)<=LIMIT:raise ValueError()
                self.send_response(200);self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(wire)));self.send_header('Cache-Control','no-store')
                self.end_headers();self.wfile.write(wire)
            except Exception:self.send_error(503)
    server=Server(address,Handler);server.slots=threading.BoundedSemaphore(max_connections)
    return server
