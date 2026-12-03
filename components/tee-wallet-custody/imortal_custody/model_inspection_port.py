"""Native-factory port for public model data; no unauthenticated HTTP endpoint.

Bind this method to the approved native host only after channel/workload and
independent provenance/replay registry acceptance. Do not expose it as a model
tool or let a browser choose native_authorize or registry dependencies.
"""
import hashlib
import re
import time
import threading
from types import MethodType
from .common import CustodyDenied, hex_digest, strict_json, snapshot_public_json
from .connection_inspection import ProtectedConnectionInspector


def decode_model_receiver_inspection(wire):
    """Decode public framing only. Protected peer and replay checks are separate."""
    try:
        if type(wire) is not bytes or not 1 <= len(wire) <= 1187840:
            raise ValueError()
        packet = strict_json(wire.decode('utf-8'))
        if type(packet) is not dict or set(packet) != {
            'protocol', 'caller', 'requestId', 'requestDigest', 'surface', 'nonce', 'content',
        } or packet['protocol'] != 'imortal-model-receiver-inspection-v1':
            raise ValueError()
        caller = packet['caller']
        if type(caller) is not dict or set(caller) != {'accountId', 'agentId', 'ownerDeviceId', 'sessionId'}:
            raise ValueError()
        for value in caller.values():
            if (type(value) is not str or not value or len(value) > 256
                    or len(value.encode('utf-16-le')) > 512 or re.search(r'[\x00-\x20\x7f]', value)):
                raise ValueError()
        request_id = packet['requestId']
        if type(request_id) is not str or not re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', request_id):
            raise ValueError()
        request_digest = hex_digest(packet['requestDigest'])
        hex_digest(packet['nonce'])
        surface, content = packet['surface'], packet['content']
        if surface not in ('request', 'response') or type(content) is not str:
            raise ValueError()
        maximum = 196608 if surface == 'request' else 65536
        if not 1 <= len(content) <= maximum:
            raise ValueError()
        content_bytes = content.encode('utf-8')
        if len(content_bytes) > maximum:
            raise ValueError()
        if surface == 'request' and hashlib.sha256(content_bytes).hexdigest() != request_digest:
            raise ValueError()
        return packet, hashlib.sha256(wire).hexdigest()
    except (ValueError, RecursionError, CustodyDenied):
        raise CustodyDenied('PROTECTED_CONTENT_INSPECTION_REQUIRED') from None


class ModelInspectionPort:
    __slots__=('inspector','registry','clock','last','_slots','_time_lock')
    _process_slots=threading.BoundedSemaphore(32)
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_MODEL_INSPECTION_CONFIGURATION')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_MODEL_INSPECTION_CONFIGURATION')
    def __init__(self, *, inspector, registry, clock):
        if any(hasattr(self,name) for name in ModelInspectionPort.__slots__):
            raise CustodyDenied('IMMUTABLE_MODEL_INSPECTION_CONFIGURATION')
        if type(inspector) is not ProtectedConnectionInspector or not callable(clock) or not all(callable(getattr(registry,k,None)) for k in ('resolve_scope','is_current','consume')):
            raise CustodyDenied('MODEL_INSPECTION_NATIVE_COMPOSITION_REQUIRED')
        object.__setattr__(self,'inspector',inspector);object.__setattr__(self,'registry',registry)
        object.__setattr__(self,'clock',clock);object.__setattr__(self,'last',-1)
        object.__setattr__(self,'_slots',threading.BoundedSemaphore(8))
        object.__setattr__(self,'_time_lock',threading.Lock())

    def now(self):
        clock,lock=self.clock,self._time_lock
        now=clock()
        if self.clock is not clock or self._time_lock is not lock:raise ValueError()
        if type(now) is not int or now<0:raise ValueError()
        with lock:
            if now<self.last:raise ValueError()
            object.__setattr__(self,'last',now)
        return now

    def inspect_serialized(self, serialized, *, native_authorize):
        local=self._slots;process=ModelInspectionPort._process_slots
        if not local.acquire(False):raise CustodyDenied('MODEL_INSPECTION_CAPACITY_UNAVAILABLE')
        try:
            if not process.acquire(False):raise CustodyDenied('MODEL_INSPECTION_CAPACITY_UNAVAILABLE')
            try:return self._inspect_admitted(serialized,native_authorize=native_authorize)
            finally:process.release()
        finally:local.release()

    def _inspect_admitted(self, serialized, *, native_authorize):
        try:
            if type(serialized) is not str or len(serialized)>32768 or not callable(native_authorize):raise ValueError()
            wire=serialized.encode('utf-8')
            if len(wire)>32768:raise ValueError()
            inspector=self.inspector;registry=self.registry;clock=self.clock
            local,process,clock_lock=self._slots,ModelInspectionPort._process_slots,self._time_lock
            resolve=registry.resolve_scope;is_current=registry.is_current;consume=registry.consume
            inspect=inspector.inspect;revalidate_deadline=inspector.revalidate_deadline
            def same_callback(left,right):
                if type(left) is MethodType and type(right) is MethodType:
                    return left.__self__ is right.__self__ and left.__func__ is right.__func__
                return left is right
            def references_current():
                if (self.inspector is not inspector or self.registry is not registry or self.clock is not clock
                    or self._slots is not local or ModelInspectionPort._process_slots is not process
                    or self._time_lock is not clock_lock):raise ValueError()
                for current_callback,captured in ((registry.resolve_scope,resolve),(registry.is_current,is_current),
                        (registry.consume,consume),(inspector.inspect,inspect),(inspector.revalidate_deadline,revalidate_deadline)):
                    if not same_callback(current_callback,captured):raise ValueError()
            started=time.monotonic_ns();last=started
            if type(started) is not int or started<0:raise ValueError()
            deadline=self.now()+20
            def fence():
                nonlocal last
                references_current()
                now=self.now();elapsed=time.monotonic_ns()
                references_current()
                if (type(elapsed) is not int or not last<=elapsed<started+20_000_000_000 or
                        now>=deadline):raise ValueError()
                last=elapsed;return now
            fence()
            packet=strict_json(serialized)
            if type(packet) is not dict or set(packet)!={'protocol','subject','surface','nonce','value'} or packet['protocol']!='imortal-model-content-inspection-v1' or packet['surface'] not in ('user','model','tool'):raise ValueError()
            hex_digest(packet['nonce'])
            subject=snapshot_public_json(native_authorize())
            fence()
            if type(subject) is not dict or set(subject)!={'accountId','sessionId'} or any(type(v) is not str or not 1<=len(v)<=160 for v in subject.values()) or packet['subject']!=subject:raise ValueError()
            fingerprint=hashlib.sha256(wire).hexdigest()
            scope=snapshot_public_json(resolve(snapshot_public_json(subject),fingerprint,packet['surface']))
            fence()
            def current():
                fence()
                if snapshot_public_json(native_authorize())!=subject:raise ValueError()
                fence()
                if is_current(snapshot_public_json(subject),fingerprint,snapshot_public_json(scope),fence()) is not True:raise ValueError()
                fence()
                if snapshot_public_json(native_authorize())!=subject:raise ValueError()
                fence()
                return True
            current()
            if consume(snapshot_public_json(subject),fingerprint,packet['nonce'],fence()) is not True:raise ValueError()
            fence()
            lease=inspect(kind=packet['surface'],scope=scope,value=packet['value'],authorize=current)
            fence()
            content_deadline=revalidate_deadline(lease,kind=packet['surface'],scope=scope,value=packet['value'],authorize=current)
            if type(content_deadline) is not int or content_deadline<0:raise ValueError()
            current()
            valid_until=min(deadline,content_deadline)
            if fence()>=valid_until:raise ValueError()
            return {'protocol':packet['protocol'],'packetDigest':fingerprint,'accepted':True,'expiresAt':valid_until*1000}
        except Exception:
            raise CustodyDenied('PROTECTED_CONTENT_INSPECTION_REQUIRED') from None
