"""I_Mortal public admission issuer core. No listener, private-key access or deployment.

All authority ports are mandatory independently enrolled implementations. The
challenge claim must atomically consume an ALREADY ISSUED role/workload/client/
channel challenge in durable rollback-resistant state, never enroll a request.
The later paired admission-consumption ledger is a separate required boundary.
Transport must derive peer_binding from verified authentication, never a header.
An external supervisor must interrupt stalled callbacks. No retries/refunds.
"""
from dataclasses import dataclass
import hashlib
import hmac
import math
import struct
import ssl
import socket
import os
import errno
import stat
import time
from typing import Callable
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

DOMAIN = b'I-MORTAL:PROVIDER-ADMISSION:V1\0'
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
MAX = 2**63 - 1
WIRE = struct.Struct('>8sIQ32s32s32s32s32sQ')

class AdmissionDenied(ValueError):
    pass

def _binding(value):
    if type(value) is not bytes or len(value) != 32 or not any(value):
        raise ValueError()
    return value

@dataclass(frozen=True)
class Request:
    role: int
    version: int
    fingerprint: bytes
    workload: bytes
    role_binding: bytes
    channel: bytes
    nonce: bytes
    started: int

@dataclass(frozen=True)
class ProviderSigningApproval:
    """Independent durable one-use signing claim; never a request enrollment."""
    issued_at: int
    authorization: bytes

@dataclass(frozen=True)
class GoogleHsmAdmissionSigner:
    """Admission-only HSM adapter; no arbitrary digest or wallet signing API.

    claim_signing must atomically consume a separately approved, already issued
    signing claim bound to KMS version, full request, authenticated peer, exact
    digest and expiry. It must never enroll these values from the call. Failures
    remain consumed, including uncertain HSM outcomes. Provenance verification
    in the enrolled digest signer must enforce the same role-separated authority.
    External native host containment must interrupt stalled ports. No retries.
    """
    signer: object
    kms_version: str
    role: int
    version: int
    public_der: bytes
    enrolled_clients: frozenset
    claim_signing: Callable
    clock: Callable
    monotonic: Callable

    def __post_init__(self):
        try:
            from imortal_custody.google_hsm import GoogleHsmDigestSigner
            if type(self.signer) is not GoogleHsmDigestSigner or type(self.kms_version) is not str or self.signer.algorithm != 'EC_SIGN_P256_SHA256' or self.signer.version != self.kms_version:
                raise ValueError()
            if type(self.role) is not int or self.role not in (1, 2) or type(self.version) is not int or not 1 <= self.version <= MAX:
                raise ValueError()
            if type(self.public_der) is not bytes or not 1 <= len(self.public_der) <= 128:
                raise ValueError()
            if self.signer.public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != self.public_der or self.signer.fingerprint != hashlib.sha256(self.public_der).hexdigest():
                raise ValueError()
            if type(self.enrolled_clients) is not frozenset or not 1 <= len(self.enrolled_clients) <= 1024:
                raise ValueError()
            for peer in self.enrolled_clients:
                _binding(peer)
            if not all(callable(port) for port in (self.claim_signing, self.clock, self.monotonic)):
                raise ValueError()
        except Exception:
            raise AdmissionDenied('PROVIDER_HSM_ENROLLMENT_REQUIRED') from None

    def __call__(self, digest, request, peer_binding, expires):
        try:
            # All signing domains require accepted JIT and ZK authorization.
            # Deny before input inspection or irreversible claim consumption;
            # the downstream HSM gate remains a separate mandatory boundary.
            from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
            require_accepted_treasury_jit_signing()
            peer = _binding(peer_binding)
            if peer not in self.enrolled_clients or type(request) is not Request or type(digest) is not bytes or len(digest) != 32:
                raise ValueError()
            if type(request.role) is not int or request.role != self.role or type(request.version) is not int or request.version != self.version:
                raise ValueError()
            if type(request.started) is not int or not 0 <= request.started <= MAX-15 or type(expires) is not int or expires != request.started+15:
                raise ValueError()
            for value in (request.fingerprint, request.workload, request.role_binding, request.channel, request.nonce):
                _binding(value)
            if request.fingerprint != hashlib.sha256(self.public_der).digest():
                raise ValueError()
            started_tick = self.monotonic()
            if type(started_tick) not in (int, float) or not math.isfinite(started_tick) or started_tick < 0:
                raise ValueError()
            last_time, last_tick = -1, started_tick
            def fresh():
                nonlocal last_time, last_tick
                now, tick = self.clock(), self.monotonic()
                if type(now) is not int or not max(last_time, request.started) <= now < expires:
                    raise ValueError()
                if type(tick) not in (int, float) or not math.isfinite(tick) or not last_tick <= tick or not 0 <= tick-started_tick < 15:
                    raise ValueError()
                last_time, last_tick = now, tick
                return now
            fresh()
            approval = self.claim_signing(self.kms_version, request, peer, digest, expires)
            if type(approval) is not ProviderSigningApproval or type(approval.issued_at) is not int or not request.started <= approval.issued_at < expires:
                raise ValueError()
            if type(approval.authorization) is not bytes or not 1 <= len(approval.authorization) <= 8192:
                raise ValueError()
            packet = WIRE.pack(b'IMPAQ001', request.role, request.version, request.fingerprint, request.workload, request.role_binding, request.channel, request.nonce, request.started)
            message = DOMAIN + packet[8:] + struct.pack('>QQI', approval.issued_at, expires, 1)
            if hashlib.sha256(message).digest() != digest or approval.issued_at > fresh():
                raise ValueError()
            # Recheck the adapter deadline at every underlying provenance check,
            # including after blocking metadata and before the private operation.
            from imortal_custody.google_hsm import GoogleHsmDigestSigner
            verify = self.signer.verify_provenance
            def provenance(fingerprint, authorization, message_digest):
                fresh()
                if fingerprint != request.fingerprint.hex() or authorization != approval.authorization or message_digest != digest or verify(fingerprint, authorization, message_digest) is not True:
                    return False
                fresh()
                return True
            scoped = GoogleHsmDigestSigner(transport=self.signer.transport, version=self.kms_version, algorithm='EC_SIGN_P256_SHA256', public_key_der=self.public_der, verify_provenance=provenance)
            signature = scoped.sign(digest, approval.authorization)
            if type(signature) is not bytes or len(signature) != 64:
                raise ValueError()
            r, s = int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big')
            if not 0 < r < ORDER or not 0 < s <= ORDER//2:
                raise ValueError()
            self.signer.public_key.verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            fresh()
            return signature
        except Exception:
            raise AdmissionDenied('PROVIDER_HSM_SIGNING_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

@dataclass(frozen=True)
class AdmissionAuthority:
    role: int
    version: int
    public_der: bytes
    enrolled_clients: frozenset
    authorize: Callable
    current: Callable
    claim_challenge: Callable
    sign_provider_admission_sha256: Callable
    clock: Callable
    monotonic: Callable

    def __post_init__(self):
        try:
            if type(self.role) is not int or self.role not in (1, 2) or type(self.version) is not int or not 1 <= self.version <= MAX:
                raise ValueError()
            if type(self.public_der) is not bytes or not 1 <= len(self.public_der) <= 128:
                raise ValueError()
            self._key()
            if type(self.enrolled_clients) is not frozenset or not self.enrolled_clients or len(self.enrolled_clients) > 1024:
                raise ValueError()
            for peer in self.enrolled_clients:
                _binding(peer)
            if not all(callable(port) for port in (self.authorize, self.current, self.claim_challenge,
                                                   self.sign_provider_admission_sha256, self.clock, self.monotonic)):
                raise ValueError()
        except Exception:
            raise AdmissionDenied('PROVIDER_AUTHORITY_ENROLLMENT_REQUIRED') from None

    def _key(self):
        key = serialization.load_der_public_key(self.public_der)
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != 'secp256r1':
            raise ValueError()
        if key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != self.public_der:
            raise ValueError()
        return key

    def handle(self, packet, peer_binding):
        try:
            peer = _binding(peer_binding)
            if peer not in self.enrolled_clients or type(packet) is not bytes or len(packet) != WIRE.size:
                raise ValueError()
            magic, *fields = WIRE.unpack(packet)
            request = Request(*fields)
            if magic != b'IMPAQ001' or request.role != self.role or request.version != self.version:
                raise ValueError()
            if request.fingerprint != hashlib.sha256(self.public_der).digest() or not 0 <= request.started <= MAX-15:
                raise ValueError()
            for value in (request.workload, request.role_binding, request.channel, request.nonce):
                _binding(value)
            last, first_tick, last_tick = -1, None, None
            def fresh():
                nonlocal last, first_tick, last_tick
                now, tick = self.clock(), self.monotonic()
                if type(now) is not int or not max(last, request.started) <= now < request.started+15:
                    raise ValueError()
                if type(tick) not in (int, float) or type(tick) is bool or not math.isfinite(tick) or tick < 0:
                    raise ValueError()
                if first_tick is None:
                    first_tick = tick
                if last_tick is not None and tick < last_tick or tick-first_tick >= 15:
                    raise ValueError()
                last, last_tick = now, tick
                return now
            fresh()
            if self.current(request, peer) is not True:
                raise ValueError()
            fresh()
            if self.authorize(request, peer) is not True:
                raise ValueError()
            issued = fresh()
            expires = min(request.started+15, issued+15)
            message = DOMAIN + packet[8:] + struct.pack('>QQI', issued, expires, 1)
            message_digest = hashlib.sha256(message).digest()
            # Must burn before signing; any later failure keeps the claim burned.
            if self.claim_challenge(request, peer, message_digest, expires) is not True:
                raise ValueError()
            fresh()
            if self.current(request, peer) is not True:
                raise ValueError()
            fresh()
            signature = self.sign_provider_admission_sha256(message_digest, request, peer, expires)
            if type(signature) is not bytes or len(signature) != 64:
                raise ValueError()
            r, s = int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big')
            if not 0 < r < ORDER or not 0 < s <= ORDER//2:
                raise ValueError()
            self._key().verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
            fresh()
            if self.current(request, peer) is not True:
                raise ValueError()
            if fresh() >= expires:
                raise ValueError()
            return struct.pack('>8sIIQQ', b'IMPA0001', request.role, 1, issued, expires) + signature
        except Exception:
            raise AdmissionDenied('PROVIDER_ADMISSION_DENIED_OR_UNCERTAIN') from None

def _deadline(monotonic,timeout_ms,deadline,inherited):
    """Trusted host timing only; an absolute deadline is not authority."""
    start=monotonic();last=start
    if type(start) not in (int,float) or not math.isfinite(start) or start<0 or type(inherited) is not bool:raise ValueError()
    limit=start+timeout_ms/1000
    if not math.isfinite(limit) or limit<=start:raise ValueError()
    if inherited:
        if type(deadline) not in (int,float) or not math.isfinite(deadline) or not start<deadline<=limit:raise ValueError()
        end=deadline
    else:
        if deadline is not None:raise ValueError()
        end=limit
    def remaining():
        nonlocal last
        now=monotonic()
        if type(now) not in (int,float) or not math.isfinite(now) or now<last or not now<end:raise ValueError()
        last=now;return end-now
    return end,remaining

class AdmissionTlsConnection:
    """One owned, already-handshaken mTLS connection; not a listening service.

    Trusted host must supply an independently enrolled server TLS context and
    interrupt stalled handshakes/callbacks. No TLS key loader or accepting factory
    is supplied. Peer identity is SHA-256 of the verified DER client certificate,
    never an address, header, claimed key or request field. Certificate rotation
    requires separate enrollment. TLS session resumption is refused.

    ALPN imortal-provider-admission/1; u32 big-endian length + 188 request bytes;
    response u32 length + 96 public receipt bytes. One frame only, then close.
    Subsequent frames are never processed. Completion is not wallet authority.
    """
    def __init__(self,*,authority,context,verify_peer,monotonic,timeout_ms=5000):
        try:
            if type(authority) is not AdmissionAuthority or not callable(verify_peer) or not callable(monotonic) or type(timeout_ms) is not int or not 250<=timeout_ms<=15000:
                raise ValueError()
            self.authority,self.context,self.verify_peer,self.monotonic=authority,context,verify_peer,monotonic
            self.timeout_ms=timeout_ms;self.used=False
            self.configuration=(authority,context,verify_peer,monotonic,timeout_ms)
            self._tls()
        except Exception:
            raise AdmissionDenied('PROVIDER_TLS_ENROLLMENT_REQUIRED') from None

    def _tls(self,connection=None,expected_peer=None):
        if any(a is not b for a,b in zip((self.authority,self.context,self.verify_peer,self.monotonic),self.configuration[:4])) or self.timeout_ms!=self.configuration[4]:raise ValueError()
        c=self.context
        if type(c) is not ssl.SSLContext or c.protocol!=ssl.PROTOCOL_TLS_SERVER or c.verify_mode!=ssl.CERT_REQUIRED or c.minimum_version<ssl.TLSVersion.TLSv1_3 or c.num_tickets!=0 or not c.options&ssl.OP_NO_COMPRESSION:
            raise ValueError()
        if connection is None:return None
        if type(connection) is not ssl.SSLSocket or connection.context is not c or not connection.server_side or connection.version()!='TLSv1.3' or connection.session_reused or connection.selected_alpn_protocol()!='imortal-provider-admission/1':raise ValueError()
        certificate=connection.getpeercert(binary_form=True)
        if type(certificate) is not bytes or not 1<=len(certificate)<=16384:raise ValueError()
        peer=hashlib.sha256(certificate).digest()
        if peer not in self.authority.enrolled_clients or expected_peer is not None and peer!=expected_peer:raise ValueError()
        return peer

    def serve(self,connection):
        return self._serve(connection,None,False)

    def serve_before(self,connection,deadline):
        """Trusted inherited monotonic deadline, never a request/peer field."""
        return self._serve(connection,deadline,True)

    def _serve(self,connection,deadline,inherited):
        try:
            if self.used:raise ValueError()
            self.used=True
            if type(connection) is not ssl.SSLSocket:raise ValueError()
            _,remaining=_deadline(self.monotonic,self.timeout_ms,deadline,inherited)
            peer=self._tls(connection);remaining()
            def current():
                self._tls(connection,peer);remaining()
                if self.verify_peer(peer) is not True:raise ValueError()
                remaining();self._tls(connection,peer)
            def read_exact(length):
                data=b''
                while len(data)<length:
                    connection.settimeout(remaining());chunk=connection.recv(length-len(data))
                    if type(chunk) is not bytes or not chunk:raise ValueError()
                    data+=chunk;remaining()
                return data
            current()
            if struct.unpack('>I',read_exact(4))[0]!=WIRE.size:raise ValueError()
            packet=read_exact(WIRE.size);current()
            receipt=self.authority.handle(packet,peer);current()
            if type(receipt) is not bytes or len(receipt)!=96:raise ValueError()
            response=struct.pack('>I',96)+receipt;offset=0
            while offset<len(response):
                connection.settimeout(remaining());sent=connection.send(response[offset:])
                if type(sent) is not int or not 0<sent<=len(response)-offset:raise ValueError()
                offset+=sent;remaining()
            return True
        except Exception:
            raise AdmissionDenied('PROVIDER_TLS_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            if type(connection) is ssl.SSLSocket:
                try:connection.close()
                except Exception:raise AdmissionDenied('PROVIDER_TLS_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

class AdmissionTlsAcceptedSocket:
    """One owned connected stream from the measured native acceptor; no bind/listen.

    Bounds handshake and the complete fixed request under ONE monotonic budget.
    Trusted callbacks still require external process retirement if they stall.
    No certificate/private-key loader, accepting policy or listener loop is added.
    The native host must exclusively own this CLOEXEC descriptor and its lifetime.
    Returns response-write completion only, never signing-worker authorization.
    """
    def __init__(self,*,authority,context,verify_peer,monotonic,timeout_ms=5000):
        try:
            AdmissionTlsConnection(authority=authority,context=context,verify_peer=verify_peer,monotonic=monotonic,timeout_ms=timeout_ms)
            self.authority,self.context,self.verify_peer,self.monotonic=authority,context,verify_peer,monotonic
            self.timeout_ms=timeout_ms;self.used=False
            self.configuration=(authority,context,verify_peer,monotonic,timeout_ms)
        except Exception:raise AdmissionDenied('PROVIDER_TLS_ACCEPTOR_ENROLLMENT_REQUIRED') from None

    def serve(self,raw):
        return self._serve(raw,None,False)

    def serve_before(self,raw,deadline):
        """Trusted acceptor deadline; requires a compatible enrolled clock domain.

        The measured host must supply it from validated public bootstrap state,
        not an address/header/frame. It cannot extend the configured TLS budget.
        This API installs no native/IPC handoff and grants no signing authority.
        """
        return self._serve(raw,deadline,True)

    def _serve(self,raw,deadline,inherited):
        secured=None
        try:
            if self.used:raise ValueError()
            self.used=True
            if type(raw) is not socket.socket or raw.fileno()<3 or os.get_inheritable(raw.fileno()) or raw.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM or raw.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=0:
                raise ValueError()
            raw.getpeername()  # Must already be connected; no connect/bind fallback.
            if any(a is not b for a,b in zip((self.authority,self.context,self.verify_peer,self.monotonic),self.configuration[:4])) or type(self.timeout_ms) is not int or self.timeout_ms!=self.configuration[4]:raise ValueError()
            end,remaining=_deadline(self.monotonic,self.timeout_ms,deadline,inherited)
            def bounded_clock():
                return end-remaining()
            # Constructor checks the current context before any TLS operation.
            request=AdmissionTlsConnection(authority=self.authority,context=self.context,verify_peer=self.verify_peer,monotonic=bounded_clock,timeout_ms=self.timeout_ms)
            raw.settimeout(remaining())
            secured=self.context.wrap_socket(raw,server_side=True,do_handshake_on_connect=False)
            secured.settimeout(remaining());secured.do_handshake();remaining()
            return request.serve_before(secured,end)
        except Exception:
            raise AdmissionDenied('PROVIDER_TLS_ACCEPTED_SOCKET_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            close_failed=False
            try:
                if secured is not None:secured.close()
            except Exception:close_failed=True
            try:
                if type(raw) is socket.socket:raw.close()
            except Exception:close_failed=True
            if close_failed:raise AdmissionDenied('PROVIDER_TLS_ACCEPTED_SOCKET_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

HANDOFF_FIELDS=('device','inode','uid','gid','family','local_address','local_port',
                'peer_address','peer_port','scope','deadline')

@dataclass(frozen=True)
class AdmissionSocketHandoff:
    """Public trusted-bootstrap metadata; not a peer/request enrollment API."""
    device:int
    inode:int
    uid:int
    gid:int
    family:int
    local_address:bytes
    local_port:int
    peer_address:bytes
    peer_port:int
    scope:bytes
    deadline:float

@dataclass(frozen=True)
class AdmissionSocketCapsule:
    """I_Mortal decoded public observations, never authenticated authority."""
    pin:AdmissionSocketHandoff
    start_ns:int
    deadline_ns:int
    receiver_pid:int
    time_namespace_device:int
    time_namespace_inode:int
    sha256:bytes

def decode_admission_capsule(packet,*,expected_sha256,expected_scope,receiver_pid,
                             time_namespace_device,time_namespace_inode,now_ns,timeout_ms):
    """I_Mortal trusted bootstrap decoder; no descriptors or signing authority.

    All expectations must come from independently enrolled native infrastructure,
    never the packet, peer, application or model. Matching bytes do not establish
    descriptor seals/provenance, socket ownership, currentness or clock identity.
    The native loader and authenticated policy remain mandatory. No I/O occurs.
    """
    try:
        if type(packet) is not bytes or len(packet)!=192 or packet[:8]!=b'IMAH0001':raise ValueError()
        for value in (expected_sha256,expected_scope):_binding(value)
        if not hmac.compare_digest(hashlib.sha256(packet).digest(),expected_sha256):raise ValueError()
        for value,maximum in ((receiver_pid,2**32-1),(time_namespace_device,2**64-1),
                              (time_namespace_inode,2**64-1),(now_ns,2**64-1)):
            if type(value) is not int or not 1<=value<=maximum:raise ValueError()
        if type(timeout_ms) is not int or not 250<=timeout_ms<=5000:raise ValueError()
        if packet[44:48]!=bytes(4) or packet[132:136]!=bytes(4) or packet[152:]!=bytes(40):raise ValueError()
        device,inode,uid,gid,family,local_port,peer_port=struct.unpack('>QQIIIII',packet[8:44])
        if not device or not inode or not uid or not gid or not 1<=local_port<=65535 or not 1<=peer_port<=65535:raise ValueError()
        if family not in (socket.AF_INET,socket.AF_INET6):raise ValueError()
        local,peer=packet[48:64],packet[64:80]
        if family==socket.AF_INET:
            if any(local[4:]) or any(peer[4:]):raise ValueError()
            local,peer=local[:4],peer[:4]
        if not any(local) or not any(peer) or not hmac.compare_digest(packet[80:112],expected_scope):raise ValueError()
        start,end,pid=struct.unpack('>QQI',packet[112:132])
        namespace_device,namespace_inode=struct.unpack('>QQ',packet[136:152])
        if (pid,namespace_device,namespace_inode)!=(receiver_pid,time_namespace_device,time_namespace_inode):raise ValueError()
        if not 0<start<=now_ns<end or not 250000000<=end-start<=timeout_ms*1000000 or (end-start)%1000000:raise ValueError()
        # Round DOWN if conversion to seconds would extend the kernel deadline.
        deadline=end/1000000000
        numerator,denominator=deadline.as_integer_ratio()
        if numerator*1000000000>end*denominator:deadline=math.nextafter(deadline,-math.inf)
        numerator,denominator=deadline.as_integer_ratio()
        if numerator*1000000000<=now_ns*denominator:raise ValueError()
        pin=AdmissionSocketHandoff(device,inode,uid,gid,family,local,local_port,peer,peer_port,expected_scope,deadline)
        return AdmissionSocketCapsule(pin,start,end,pid,namespace_device,namespace_inode,expected_sha256)
    except Exception:raise AdmissionDenied('PROVIDER_PUBLIC_CAPSULE_DENIED') from None

class AdmissionTlsInheritedSocket:
    """I_Mortal trusted Linux receiver for fixed inherited accepted socket FD3.

    No FD/path selector, listener, connector, key loader, environment or FFI.
    Inspect through an owned duplicate. Only after independently authenticated
    handoff verification and pin/alias rechecks is borrowed FD3 consumed. The
    owned socket then passes to serve_before with the SAME absolute deadline.
    Local /proc/self/fd metadata scanning is not proof of global exclusivity or
    a kernel sandbox. Launcher provenance, transport, clock-domain enrollment
    and complete process retirement remain mandatory and uninstalled.
    """
    def __init__(self,*,handler,pin,verify_handoff):
        try:
            if type(handler) is not AdmissionTlsAcceptedSocket or type(pin) is not AdmissionSocketHandoff or not callable(verify_handoff):raise ValueError()
            self.handler,self.pin,self.verify_handoff=handler,pin,verify_handoff
            self.configuration=(handler,pin,verify_handoff)
            self.pin_values=tuple(getattr(pin,name) for name in HANDOFF_FIELDS)
            self.owner=(os.getpid(),os.getuid(),os.getgid())
            self.used=False;self._enrollment()
        except Exception:raise AdmissionDenied('PROVIDER_INHERITED_SOCKET_ENROLLMENT_REQUIRED') from None

    def _enrollment(self):
        if os.name!='posix' or os.getuid()==0 or os.getgid()==0 or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid() or self.owner!=(os.getpid(),os.getuid(),os.getgid()):raise ValueError()
        if os.listdir('/proc/self/task')!=[str(self.owner[0])]:raise ValueError()
        if any(a is not b for a,b in zip((self.handler,self.pin,self.verify_handoff),self.configuration)):raise ValueError()
        p=self.pin
        if type(self.handler) is not AdmissionTlsAcceptedSocket or self.handler.used is not False or type(p) is not AdmissionSocketHandoff or not callable(self.verify_handoff):raise ValueError()
        if tuple(getattr(p,name) for name in HANDOFF_FIELDS)!=self.pin_values:raise ValueError()
        for name,maximum in (('device',2**64-1),('inode',2**64-1),('uid',2**32-1),('gid',2**32-1),('local_port',65535),('peer_port',65535)):
            value=getattr(p,name)
            if type(value) is not int or not 1<=value<=maximum:raise ValueError()
        if type(p.family) is not int or p.family not in (socket.AF_INET,socket.AF_INET6):raise ValueError()
        size=4 if p.family==socket.AF_INET else 16
        if any(type(value) is not bytes or len(value)!=size or not any(value) for value in (p.local_address,p.peer_address)):raise ValueError()
        if type(p.scope) is not bytes or len(p.scope)!=32 or not any(p.scope):raise ValueError()
        if type(p.deadline) not in (int,float) or not math.isfinite(p.deadline) or p.deadline<0:raise ValueError()

    def _local_aliases(self,allowed):
        entries=os.listdir('/proc/self/fd')
        if len(entries)>256:raise ValueError()
        for name in entries:
            if not name.isascii() or not name.isdecimal() or len(name)>10:raise ValueError()
            fd=int(name)
            try:metadata=os.fstat(fd)
            except OSError as exc:
                if exc.errno==errno.EBADF:continue
                raise
            if (metadata.st_dev,metadata.st_ino)==(self.pin.device,self.pin.inode) and fd not in allowed:raise ValueError()

    def _pin(self,raw,borrowed):
        self._enrollment();p=self.pin
        if type(raw) is not socket.socket:raise ValueError()
        fd=raw.fileno()
        if fd<3 or os.get_inheritable(fd) or os.get_blocking(fd):raise ValueError()
        metadata=os.fstat(fd)
        if not stat.S_ISSOCK(metadata.st_mode) or (metadata.st_dev,metadata.st_ino,metadata.st_uid,metadata.st_gid)!=(p.device,p.inode,p.uid,p.gid):raise ValueError()
        if raw.family!=p.family or raw.proto!=socket.IPPROTO_TCP or raw.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM or raw.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=0 or raw.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR)!=0:raise ValueError()
        for address,expected,port in ((raw.getsockname(),p.local_address,p.local_port),(raw.getpeername(),p.peer_address,p.peer_port)):
            if len(address)!=(2 if p.family==socket.AF_INET else 4) or socket.inet_pton(p.family,address[0])!=expected or address[1]!=port:raise ValueError()
            if p.family==socket.AF_INET6 and address[2:]!=(0,0):raise ValueError()
        if borrowed:
            original=os.fstat(3)
            if (original.st_dev,original.st_ino,original.st_uid,original.st_gid,original.st_mode)!=(metadata.st_dev,metadata.st_ino,metadata.st_uid,metadata.st_gid,metadata.st_mode) or os.get_blocking(3):raise ValueError()
        self._local_aliases({3,fd} if borrowed else {fd})

    def serve_inherited(self):
        raw=None;duplicate=None
        try:
            if self.used:raise ValueError()
            self.used=True;self._enrollment()
            deadline=self.pin.deadline
            _,remaining=_deadline(self.handler.monotonic,self.handler.timeout_ms,deadline,True)
            original=os.fstat(3)
            if not stat.S_ISSOCK(original.st_mode) or (original.st_dev,original.st_ino,original.st_uid,original.st_gid)!=(self.pin.device,self.pin.inode,self.pin.uid,self.pin.gid) or os.get_blocking(3):raise ValueError()
            duplicate=os.dup(3)
            raw=socket.socket(fileno=duplicate);duplicate=None
            self._pin(raw,True);remaining()
            proof=AdmissionSocketHandoff(**dict(zip(HANDOFF_FIELDS,self.pin_values)))
            if self.verify_handoff(proof) is not True:raise ValueError()
            remaining();self._pin(raw,True)
            os.set_inheritable(3,False)
            self._pin(raw,True)
            os.close(3)  # Once: uncertain close requires whole-process retirement.
            self._pin(raw,False);remaining()
            proof=AdmissionSocketHandoff(**dict(zip(HANDOFF_FIELDS,self.pin_values)))
            if self.verify_handoff(proof) is not True:raise ValueError()
            remaining();self._pin(raw,False)
            return self.handler.serve_before(raw,deadline)
        except Exception:
            raise AdmissionDenied('PROVIDER_INHERITED_SOCKET_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            try:
                if raw is not None:raw.close()
                elif duplicate is not None:os.close(duplicate)
            except Exception:raise AdmissionDenied('PROVIDER_INHERITED_SOCKET_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

class AdmissionTlsCapsuleReceiver:
    """I_Mortal trusted host composition, never app/model enrollment.

    Packet must come from the native-only sealed FD4 bridge. Expectations and
    currentness must come from independent enrolled infrastructure, never the
    packet or a customer/model. This class does not authenticate that provenance
    by itself. No FD4 reader, native import, key loader or launcher is installed.
    """
    def __init__(self,*,handler,expected_sha256,expected_scope,receiver_pid,
                 time_namespace_device,time_namespace_inode,verify_capsule,verify_handoff):
        try:
            self.handler,self.verify_capsule,self.verify_handoff=handler,verify_capsule,verify_handoff
            self.expected_sha256,self.expected_scope=expected_sha256,expected_scope
            self.receiver_pid,self.time_namespace_device,self.time_namespace_inode=receiver_pid,time_namespace_device,time_namespace_inode
            self.configuration=(handler,verify_capsule,verify_handoff)
            self.expectations=(expected_sha256,expected_scope,receiver_pid,time_namespace_device,time_namespace_inode)
            self.owner=(os.getpid(),os.getuid(),os.getgid());self.used=False;self._enrollment()
        except Exception:raise AdmissionDenied('PROVIDER_CAPSULE_RECEIVER_ENROLLMENT_REQUIRED') from None

    def _enrollment(self):
        if os.name!='posix' or os.getuid()==0 or os.getgid()==0 or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid() or self.owner!=(os.getpid(),os.getuid(),os.getgid()):raise ValueError()
        if os.listdir('/proc/self/task')!=[str(self.owner[0])]:raise ValueError()
        if any(a is not b for a,b in zip((self.handler,self.verify_capsule,self.verify_handoff),self.configuration)):raise ValueError()
        if type(self.handler) is not AdmissionTlsAcceptedSocket or self.handler.used is not False or self.handler.monotonic is not time.monotonic or type(self.handler.timeout_ms) is not int or not 250<=self.handler.timeout_ms<=5000:raise ValueError()
        if not callable(self.verify_capsule) or not callable(self.verify_handoff):raise ValueError()
        if (self.expected_sha256,self.expected_scope,self.receiver_pid,self.time_namespace_device,self.time_namespace_inode)!=self.expectations:raise ValueError()
        _binding(self.expected_sha256);_binding(self.expected_scope)
        for value,maximum in ((self.receiver_pid,2**32-1),(self.time_namespace_device,2**64-1),(self.time_namespace_inode,2**64-1)):
            if type(value) is not int or not 1<=value<=maximum:raise ValueError()
        namespace=os.stat('/proc/self/ns/time')
        if self.receiver_pid!=self.owner[0] or (namespace.st_dev,namespace.st_ino)!=(self.time_namespace_device,self.time_namespace_inode):raise ValueError()

    def _capsule(self,packet):
        self._enrollment()
        return decode_admission_capsule(packet,expected_sha256=self.expected_sha256,expected_scope=self.expected_scope,
            receiver_pid=self.receiver_pid,time_namespace_device=self.time_namespace_device,time_namespace_inode=self.time_namespace_inode,
            now_ns=time.monotonic_ns(),timeout_ms=self.handler.timeout_ms)

    def serve_capsule(self,packet):
        try:
            if self.used:raise ValueError()
            self.used=True;decoded=self._capsule(packet)
            if self.verify_capsule(packet) is not True:raise ValueError()
            if self._capsule(packet)!=decoded:raise ValueError()
            pin_values=tuple(getattr(decoded.pin,name) for name in HANDOFF_FIELDS)
            def current(proof):
                self._capsule(packet)
                if type(proof) is not AdmissionSocketHandoff or tuple(getattr(proof,name) for name in HANDOFF_FIELDS)!=pin_values:raise ValueError()
                if self.verify_capsule(packet) is not True or self.verify_handoff(proof) is not True:raise ValueError()
                if self._capsule(packet)!=decoded:raise ValueError()
                return True
            receiver=AdmissionTlsInheritedSocket(handler=self.handler,pin=decoded.pin,verify_handoff=current)
            return receiver.serve_inherited()
        except Exception:raise AdmissionDenied('PROVIDER_CAPSULE_RECEIVER_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
