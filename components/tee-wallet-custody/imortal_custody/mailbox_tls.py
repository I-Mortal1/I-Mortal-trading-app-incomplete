"""One-connection attested operator mailbox-input transport; no deployment.

The receiving service must independently authenticate the operator and enforce
root-authorized enrollment/admission. A transport receipt is NOT enrollment.
No signing key, wallet key, DNS lookup, proxy, redirect, retry or TLS bypass.
"""
import ipaddress
import socket
import ssl
import struct
import threading
import time
from urllib.parse import urlsplit
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json
from .client_channel import AttestedChannelVerifier
from .google_snp_channel import GoogleSnpChannelVerifier
from .release_status import SignedChannelReleaseAuthority


class AttestedMailboxTlsClient:
    def __init__(self,*,context,channel,peer_ip):
        try:
            if (type(context) is not ssl.SSLContext or type(channel) is not AttestedChannelVerifier
                    or type(channel.vendor) is not GoogleSnpChannelVerifier
                    or type(channel.vendor.release_authority) is not SignedChannelReleaseAuthority):raise ValueError()
            ip=ipaddress.ip_address(peer_ip)
            if ip.is_unspecified or ip.is_multicast or '%' in peer_ip or str(ip)!=peer_ip:raise ValueError()
            u=urlsplit(channel.origin)
            self.context,self.channel,self.ip=context,channel,peer_ip
            self.host,self.port=u.hostname,u.port or 443
            self._monotonic=time.monotonic
            self._objects=(context,channel,channel.vendor,channel.clock,self._monotonic)
            self._methods=(channel.challenge,channel.verify)
            self._profile_pin=(peer_ip,self.host,self.port,channel.origin,channel.policy,channel.workload,channel.release,channel.platform)
            self._lock=threading.Lock()
            self._profile()
        except Exception:raise CustodyDenied('PINNED_ATTESTED_MAIL_TLS_CLIENT_REQUIRED') from None

    def _profile(self):
        c=self.channel
        if (any(a is not b for a,b in zip((self.context,c,c.vendor,c.clock,self._monotonic),self._objects))
                or (c.challenge,c.verify)!=self._methods
                or (self.ip,self.host,self.port,c.origin,c.policy,c.workload,c.release,c.platform)!=self._profile_pin
                or self.context.protocol!=ssl.PROTOCOL_TLS_CLIENT or not self.context.check_hostname
                or self.context.verify_mode!=ssl.CERT_REQUIRED
                or self.context.minimum_version<ssl.TLSVersion.TLSv1_3):raise ValueError()
        c.vendor._profile();c.vendor.release_authority._profile()

    def submit(self,*,intent_ref,password):
        raw=tls=None;nonce=None;timer=None;acquired=False
        try:
            if type(password) is not bytearray or not 1<=len(password)<=512 or 0 in password:raise ValueError()
            hex_digest(intent_ref)
            acquired=self._lock.acquire(blocking=False)
            if not acquired:raise ValueError()
            self._profile()
            started=self.channel.clock();tick=self._monotonic()
            if type(started) is not int or type(tick) is not float:raise ValueError()
            sockets=[];expired=threading.Event()
            def timeout():
                expired.set()
                for sock in tuple(sockets):
                    try:sock.shutdown(socket.SHUT_RDWR)
                    except Exception:pass
                    try:sock.close()
                    except Exception:pass
            timer=threading.Timer(60,timeout);timer.daemon=True;timer.start()
            cert=None;proof=None
            def guard():
                self._profile()
                now,end=self.channel.clock(),self._monotonic()
                if (expired.is_set() or type(now) is not int or type(end) is not float
                        or not 0<=now-started<60 or not 0<=end-tick<60):raise ValueError()
                if tls is not None:
                    if tls.context is not self.context:raise ValueError()
                    if cert is not None and tls.version()!='TLSv1.3':raise ValueError()
                    if cert is not None and tls.getpeercert(binary_form=True)!=cert:raise ValueError()
                if proof is not None and not now<proof['expires_at']:raise ValueError()
                return min(60-(end-tick),60-(now-started))
            def send(data):
                remaining=memoryview(data)
                try:
                    while remaining:
                        tls.settimeout(guard());n=tls.send(remaining)
                        if type(n) is not int or n<=0:raise ValueError()
                        remaining=remaining[n:]
                        guard()
                finally:remaining.release()
            def receive(count):
                output=bytearray()
                while len(output)<count:
                    tls.settimeout(guard());part=tls.recv(count-len(output))
                    if not part:raise ValueError()
                    output.extend(part);guard()
                return output
            def frame(value):
                data=canonical(value)
                if not 0<len(data)<=65536:raise ValueError()
                send(struct.pack('!I',len(data)));send(data)
            def response(limit):
                length=struct.unpack('!I',receive(4))[0]
                if not 0<length<=limit:raise ValueError()
                return strict_json(bytes(receive(length)))
            family=socket.AF_INET6 if ':' in self.ip else socket.AF_INET
            raw=socket.socket(family,socket.SOCK_STREAM);sockets.append(raw)
            raw.settimeout(guard());raw.connect((self.ip,self.port));guard()
            tls=self.context.wrap_socket(raw,server_hostname=self.host,do_handshake_on_connect=False);sockets.append(tls)
            tls.settimeout(guard());tls.do_handshake();guard()
            cert=tls.getpeercert(binary_form=True)
            if type(cert) is not bytes or not cert:raise ValueError()
            binding=self.channel.challenge(cert);nonce=binding['nonce']
            frame(dict(protocol='imortal-mailbox-attestation-request-v1',binding=binding))
            wire=response(4*1024*1024+1024)
            if type(wire) is not dict or set(wire)!={'protocol','token'} or wire['protocol']!='imortal-mailbox-attestation-response-v1':raise ValueError()
            proof=self.channel.verify(binding,wire['token'],cert);guard()
            # Public authorization reference only. No password JSON/string/hash.
            frame(dict(protocol='imortal-mailbox-input-v1',intent_ref=intent_ref,
                binding_digest=digest(binding),password_bytes=len(password)))
            guard();send(password);guard()
            receipt=response(4096)
            expected=dict(protocol='imortal-mailbox-input-received-v1',intent_ref=intent_ref,binding_digest=digest(binding))
            if receipt!=expected:raise ValueError()
            guard()
            return dict(receipt)  # Input received, NOT root completion/admission.
        except Exception:raise CustodyDenied('ATTESTED_MAIL_INPUT_FAILED_OR_UNCERTAIN') from None
        finally:
            if timer is not None:timer.cancel()
            if nonce is not None:
                try:self.channel.pending.pop(nonce,None)
                except Exception:pass
            for sock in (tls,raw):
                if sock is not None:
                    try:sock.close()
                    except Exception:pass
            if acquired:self._lock.release()
            if type(password) is bytearray:password[:]=b'\0'*len(password)
