"""I_Mortal verifier-only signed checkpoint client.

No authority store, signing implementation, private SQLite or treasury JIT import.
A valid signature still requires independent transport/current trust admission.
"""
import secrets
import inspect
import threading
import time
from types import MethodType, BuiltinMethodType, FunctionType
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from .attestation import decode64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def head(value):
    value=snapshot_public_json(value)
    if type(value) is not dict or set(value)!={'sequence','head'} or type(value['sequence'])is not int or not 0<=value['sequence']<2**63:
        raise CustodyDenied('INVALID_CHECKPOINT')
    hex_digest(value['head']);return dict(value)


def _same_checkpoint_port(actual,pinned):
    if actual is pinned:return True
    if type(actual) is MethodType and type(pinned) is MethodType:
        return actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__
    if type(actual) is BuiltinMethodType and type(pinned) is BuiltinMethodType:
        return (actual.__self__ is pinned.__self__ and type(actual.__name__) is str
                and type(pinned.__name__) is str and actual.__name__==pinned.__name__)
    return False


def _checkpoint_exchange(transport):
    """Resolve only explicit Python functions; never execute attribute getters.

    This qualifies a local callback, not native identity or transport admission.
    Dynamic __getattr__, properties and arbitrary callable objects are denied.
    """
    raw=inspect.getattr_static(transport,'exchange')
    if type(raw) is FunctionType:
        if raw.__code__.co_flags & (0x20 | 0x80 | 0x200):raise ValueError()
        class_raw=inspect.getattr_static(type(transport),'exchange',None)
        return MethodType(raw,transport) if class_raw is raw else raw
    if type(raw) is MethodType and type(raw.__func__) is FunctionType:
        if raw.__func__.__code__.co_flags & (0x20 | 0x80 | 0x200):raise ValueError()
        return raw
    raise ValueError()


class SignedCheckpointClient:
    __slots__=('key','transport','clock','_slots','_ports','_retired')
    _process_slots=threading.BoundedSemaphore(32)
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_CHECKPOINT_CLIENT_CONFIGURATION')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_CHECKPOINT_CLIENT_CONFIGURATION')
    def __init__(self,*,transport,public_key=None,clock,signature_profile=None):
        if any(hasattr(self,name) for name in SignedCheckpointClient.__slots__):
            raise CustodyDenied('IMMUTABLE_CHECKPOINT_CLIENT_CONFIGURATION')
        from .I_Mortal_public_signature_profile import P256SignatureProfile
        if signature_profile is not None:
            if public_key is not None or type(signature_profile) is not P256SignatureProfile or signature_profile.role != "checkpoint":
                raise CustodyDenied("PINNED_CHECKPOINT_SIGNATURE_PROFILE_REQUIRED")
            key=signature_profile
        else:
            key=Ed25519PublicKey.from_public_bytes(public_key)
        object.__setattr__(self,'key',key);object.__setattr__(self,'transport',transport)
        object.__setattr__(self,'clock',clock);object.__setattr__(self,'_slots',threading.BoundedSemaphore(1))
        object.__setattr__(self,'_retired',threading.Event())
        try:
            ports=(_checkpoint_exchange(transport),key.verify)
            if not all(callable(port) for port in ports):raise ValueError()
            object.__setattr__(self,'_ports',ports)
        except Exception:raise CustodyDenied('PINNED_CHECKPOINT_PORTS_REQUIRED') from None
    def _request(self,operation,stream,**extra):
        if self._retired.is_set():raise CustodyDenied('CHECKPOINT_CLIENT_RETIRED')
        local=self._slots;process=SignedCheckpointClient._process_slots
        if not local.acquire(False):raise CustodyDenied('CHECKPOINT_REQUEST_CAPACITY_UNAVAILABLE')
        try:
            if not process.acquire(False):raise CustodyDenied('CHECKPOINT_REQUEST_CAPACITY_UNAVAILABLE')
            try:return self._request_admitted(operation,stream,**extra)
            finally:process.release()
        finally:local.release()
    def _request_admitted(self,operation,stream,**extra):
        try:
            started=time.monotonic_ns();last=started
            if type(started) is not int or started<0:raise ValueError()
            transport=self.transport;key=self.key;clock=self.clock
            exchange=self._ports[0];verify=self._ports[1]
            ports=self._ports
            def references_current():
                if (self._retired.is_set() or self.transport is not transport or self.key is not key or self.clock is not clock
                        or self._ports is not ports or type(ports) is not tuple or len(ports)!=2
                        or not _same_checkpoint_port(_checkpoint_exchange(transport),ports[0])
                        or not _same_checkpoint_port(key.verify,ports[1])):raise ValueError()
            references_current()
            request=snapshot_public_json({'protocol':'imortal-checkpoint-v1','operation':operation,'stream':hex_digest(stream),'nonce':secrets.token_hex(32),**extra})
            expected_digest=digest(request)
            def elapsed_fence():
                nonlocal last
                current=time.monotonic_ns()
                if type(current) is not int or not last<=current<started+5_000_000_000:raise ValueError()
                last=current
            issued=clock();references_current()
            if type(issued) is not int or not 0<=issued<2**63:raise ValueError()
            elapsed_fence()
            wire=snapshot_public_json(exchange(snapshot_public_json(request)))
            references_current()
            elapsed_fence()
            if (type(wire) is not dict or set(wire)!={'payload','signature'}
                    or type(wire['signature']) is not str or len(wire['signature'])!=86):raise ValueError()
            p=wire['payload']
            if (type(p) is not dict or set(p)!={'protocol','operation','stream','nonce','request_digest','issued_at','expires_at','result'}
                    or p['protocol']!='imortal-checkpoint-receipt-v1'
                    or any(p[k]!=request[k] for k in ('operation','stream','nonce'))
                    or p['request_digest']!=expected_digest
                    or type(p['issued_at']) is not int or type(p['expires_at']) is not int):raise ValueError()
            # Reject malformed public data before invoking the crypto port.
            if not 0<=p['issued_at']<p['expires_at']<2**63 or p['expires_at']>p['issued_at']+15:raise ValueError()
            if operation=='read':result=head(p['result'])
            else:
                if type(p['result']) is not bool:raise ValueError()
                result=p['result']
            verify(decode64(wire['signature']),canonical(p));references_current()
            now=clock();references_current()
            elapsed_fence()
            if type(now) is not int or not issued<=now<=issued+5:raise ValueError()
            if type(now)is not int or type(p['issued_at'])is not int or type(p['expires_at'])is not int or not now-5<=p['issued_at']<=now<p['expires_at']<=p['issued_at']+15:raise ValueError()
            return result
        except Exception:
            self._retired.set()
            raise CustodyDenied('CHECKPOINT_RESPONSE_INVALID_OR_UNCERTAIN') from None
    def read(self,stream):return self._request('read',stream)
    def compare_and_swap(self,stream,expected,new):return self._request('cas',stream,expected=head(expected),next=head(new))

