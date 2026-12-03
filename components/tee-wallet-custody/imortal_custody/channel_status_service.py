"""Read-only channel-status service protocol and narrowly scoped HSM signer.

No approval publisher, listener, trust enrollment, IAM grant or accepting default.
Publication, durable witness, peer authentication and provenance are independent.
"""
from copy import deepcopy
from types import MethodType
import hashlib
import math
import threading
import time
from urllib.parse import urlsplit
from .common import CustodyDenied, canonical, digest, hex_digest,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .checkpoint import b64
from .google_hsm import GoogleHsmDigestSigner, P256SignatureProfile
from .journal import AuthorizationJournal


def _same_callback(actual,pinned):
    return actual is pinned or (type(actual) is MethodType and type(pinned) is MethodType
        and actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__)


def _clients_digest(clients):
    if type(clients) is not dict or not clients:raise ValueError()
    plain={}
    for peer,slots in clients.items():
        if type(peer) is not str or type(slots) is not frozenset or not slots:raise ValueError()
        hex_digest(peer)
        for slot in slots:
            if type(slot) is not str:raise ValueError()
            hex_digest(slot)
        plain[peer]=sorted(slots)
    return digest(plain)


def _binding(value):
    fields={'origin','release_digest','policy_digest','workload_digest','channel_spki_digest'}
    if (type(value) is not dict or len(value)!=5 or any(type(k) is not str for k in value)
            or set(value)!=fields or any(type(v) is not str or not 1<=len(v)<=2048 for v in value.values())):
        raise ValueError()
    result=dict(value);url=urlsplit(result['origin'])
    if (url.scheme!='https' or not url.hostname or url.username or url.password
            or url.path not in ('','/') or url.query or url.fragment
            or any(ord(c)<33 or ord(c)>126 for c in result['origin'])):raise ValueError()
    if url.port is not None and not 1<=url.port<=65535:raise ValueError()
    for name in fields-{'origin'}:hex_digest(result[name])
    return result


def _request(value):
    if (type(value) is not dict or len(value)!=4 or any(type(k) is not str for k in value)
            or set(value)!={'protocol','binding','nonce','minimum_revision'}
            or type(value['protocol']) is not str or value['protocol']!='imortal-channel-release-status-v1'
            or type(value['nonce']) is not str
            or type(value['minimum_revision']) is not int or not 1<=value['minimum_revision']<2**63):raise ValueError()
    return dict(protocol=value['protocol'],binding=_binding(value['binding']),
                nonce=hex_digest(value['nonce']),minimum_revision=value['minimum_revision'])


def status_slot(binding):
    return digest(dict(protocol='imortal-channel-release-slot-v1',binding=_binding(binding)))


def _record(value,request,now):
    fields={'request_id','state','binding','revision','expires_at'}
    if (type(now) is not int or not 0<=now<2**63 or type(value) is not dict or len(value)!=5 or any(type(k) is not str for k in value)
            or set(value)!=fields or type(value['state']) is not str
            or value['state'] not in ('release-approved','release-revoked')
            or type(value['request_id']) is not str or value['request_id']!=status_slot(request['binding'])
            or type(value['revision']) is not int or not request['minimum_revision']<=value['revision']<2**63
            or type(value['expires_at']) is not int or not now<value['expires_at']<2**63
            or _binding(value['binding'])!=request['binding']):raise ValueError()
    return {**value,'binding':dict(value['binding'])}


class GoogleHsmChannelStatusSigner:
    def __init__(self, *, signer, profile, resolve_authorization, clock):
        try:
            if (type(signer) is not GoogleHsmDigestSigner or type(profile) is not P256SignatureProfile
                    or profile.role!='release' or signer.algorithm!='EC_SIGN_P256_SHA256'
                    or signer.version!=profile.version or signer.fingerprint!=profile.fingerprint
                    or not callable(resolve_authorization) or not callable(clock)):raise ValueError()
            self.signer,self.profile,self.resolve,self.clock=signer,profile,resolve_authorization,clock
            self._monotonic=time.monotonic
            self._objects=(signer,profile,signer.transport,signer.public_key,profile.key,resolve_authorization,clock,self._monotonic)
            self._methods=(signer.sign,signer.transport.exchange,signer.verify_provenance,profile.message,profile.verify)
            self._pin=(signer.version,signer.fingerprint,signer.algorithm,profile.version,profile.fingerprint,profile.role)
        except Exception:raise CustodyDenied('SCOPED_CHANNEL_STATUS_SIGNER_REQUIRED') from None

    def _check(self):
        s,p=self.signer,self.profile
        if (type(s) is not GoogleHsmDigestSigner or type(p) is not P256SignatureProfile
                or type(self._objects) is not tuple or len(self._objects)!=8
                or type(self._methods) is not tuple or len(self._methods)!=5
                or type(self._pin) is not tuple or len(self._pin)!=6
                or any(a is not b for a,b in zip((s,p,s.transport,s.public_key,p.key,self.resolve,self.clock,self._monotonic),self._objects))
                or not all(_same_callback(a,b)for a,b in zip(
                    (s.sign,s.transport.exchange,s.verify_provenance,p.message,p.verify),self._methods))
                or snapshot_public_json([s.version,s.fingerprint,s.algorithm,p.version,p.fingerprint,p.role])
                    !=snapshot_public_json(list(self._pin))):raise ValueError()

    def sign(self,payload,*,request,record,peer_fingerprint):
        require_accepted_treasury_jit_signing()
        try:
            self._check();request=_request(request);now=self.clock();tick=self._monotonic()
            if type(now) is not int or type(tick) is not float or not math.isfinite(tick):raise ValueError()
            def budget():
                self._check();end=self._monotonic();current=self.clock()
                if (type(end) is not float or not math.isfinite(end) or not 0<=end-tick<10
                        or type(current) is not int or not now<=current<payload['expires_at']):raise ValueError()
            record=_record(record,request,now)
            if type(peer_fingerprint) is not str:raise ValueError()
            hex_digest(peer_fingerprint)
            fields={'protocol','nonce','request_digest','revision','issued_at','expires_at','approved'}
            if (type(payload) is not dict or len(payload)!=7 or any(type(k) is not str for k in payload)
                    or set(payload)!=fields
                    or type(payload['protocol']) is not str or payload['protocol']!='imortal-channel-release-status-receipt-v1'
                    or type(payload['nonce']) is not str or payload['nonce']!=request['nonce']
                    or type(payload['request_digest']) is not str or payload['request_digest']!=digest(request)
                    or type(payload['revision']) is not int or payload['revision']!=record['revision']
                    or type(payload['approved']) is not bool or payload['approved']!=(record['state']=='release-approved')
                    or type(payload['issued_at']) is not int or not now-5<=payload['issued_at']<=now
                    or type(payload['expires_at']) is not int
                    or not now<payload['expires_at']<=min(record['expires_at'],payload['issued_at']+15)):raise ValueError()
            payload=dict(payload)
            raw=canonical(payload);signing_digest=hashlib.sha256(self.profile.message(raw)).digest()
            context=dict(protocol='imortal-channel-status-signing-authorization-v1',
                request=deepcopy(request),record=deepcopy(record),payload=dict(payload),peer_fingerprint=peer_fingerprint,
                payload_digest=hashlib.sha256(raw).hexdigest(),signing_digest=signing_digest.hex(),
                key_version=self.signer.version,key_fingerprint=self.signer.fingerprint)
            authorization=self.resolve(context)
            if authorization is None:raise ValueError()
            budget();signature=self.signer.sign(signing_digest,authorization)
            self.profile.verify(signature,raw);budget()
            finished=self.clock()
            if type(finished) is not int or not now<=finished<payload['expires_at']:raise ValueError()
            return signature
        except Exception:raise CustodyDenied('CHANNEL_STATUS_SIGNATURE_DENIED_OR_UNCERTAIN') from None


class ChannelReleaseStatusProtocol:
    def __init__(self, *, journal, signer, clients, clock):
        try:
            if (type(journal) is not AuthorizationJournal or type(signer) is not GoogleHsmChannelStatusSigner
                    or signer.clock is not clock or type(clients) is not dict or not clients):raise ValueError()
            allowed={}
            for peer,slots in clients.items():
                if type(peer) is not str:raise ValueError()
                hex_digest(peer)
                if type(slots) is not frozenset or not slots:raise ValueError()
                for slot in slots:
                    if type(slot) is not str:raise ValueError()
                    hex_digest(slot)
                allowed[peer]=slots
            self.journal,self.signer,self.clock,self.clients=journal,signer,clock,allowed
            self._objects=(journal,journal.anchor,signer,clock)
            self._methods=(journal.current,signer.sign,signer._check)
            self._monotonic=time.monotonic
            self._timer=self._monotonic
            self._clients=_clients_digest(allowed)
            self._lock=threading.Lock()
        except Exception:raise CustodyDenied('ANCHORED_CHANNEL_STATUS_SERVICE_REQUIRED') from None

    def _check(self):
        objects,methods,clients=self._objects,self._methods,self._clients
        def local():
            if (type(objects) is not tuple or len(objects)!=4
                    or type(methods) is not tuple or len(methods)!=3 or type(clients) is not str
                    or self._objects is not objects or self._methods is not methods or self._clients is not clients
                    or type(self.journal) is not AuthorizationJournal
                    or type(self.signer) is not GoogleHsmChannelStatusSigner
                    or any(a is not b for a,b in zip((self.journal,self.journal.anchor,self.signer,self.clock),objects))
                    or not all(_same_callback(a,b)for a,b in zip(
                        (self.journal.current,self.signer.sign,self.signer._check),methods))
                    or self._monotonic is not self._timer or _clients_digest(self.clients)!=clients):raise ValueError()
        local();methods[2]();local()

    def handle(self,request,peer_fingerprint):
        require_accepted_treasury_jit_signing()
        with self._lock:
            try:
                self._check();request=_request(request)
                if type(peer_fingerprint) is not str:raise ValueError()
                hex_digest(peer_fingerprint)
                slot=status_slot(request['binding'])
                if slot not in self.clients.get(peer_fingerprint,frozenset()):raise ValueError()
                now=self.clock();tick=self._monotonic()
                if (type(now) is not int or not 0<=now<2**63-15 or type(tick) is not float
                        or not math.isfinite(tick)):raise ValueError()
                record=_record(self.journal.current(slot),request,now)
                payload=dict(protocol='imortal-channel-release-status-receipt-v1',nonce=request['nonce'],
                    request_digest=digest(request),revision=record['revision'],issued_at=now,
                    expires_at=min(now+15,record['expires_at']),approved=record['state']=='release-approved')
                self._check()
                if _record(self.journal.current(slot),request,self.clock())!=record:raise ValueError()
                before=self._monotonic()
                if type(before) is not float or not math.isfinite(before) or not 0<=before-tick<10:raise ValueError()
                signature=self.signer.sign(payload,request=request,record=record,peer_fingerprint=peer_fingerprint)
                self._check();finished=self.clock();end=self._monotonic()
                if (type(finished) is not int or not now<=finished<payload['expires_at'] or type(end) is not float
                        or not math.isfinite(end-tick) or not 0<=end-tick<10
                        or _record(self.journal.current(slot),request,finished)!=record):raise ValueError()
                return dict(payload=payload,signature=b64(signature))
            except Exception:raise CustodyDenied('CHANNEL_STATUS_REQUEST_DENIED_OR_UNCERTAIN') from None
