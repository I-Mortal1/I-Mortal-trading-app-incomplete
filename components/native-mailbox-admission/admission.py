"""I_Mortal mailbox-purpose admission for an independently enrolled native handoff.

No authority issuer, credential input, root consumption or TLS compatibility
adapter. A deployment controller must supply independently approved scope/pins.
This verifier does not make the SSL-only enrollment factory accept native IPC.
"""
from copy import deepcopy
import math
import secrets
import threading
import time
from imortal_custody.attestation import decode64
from imortal_custody.common import CustodyDenied, canonical, digest, hex_digest
from imortal_custody.google_hsm import P256SignatureProfile
from imortal_custody.native_tls_handoff import NativeTlsHandoff


def _decode_receipt(wire):
    """Public bounded schema only; returned fields are NOT verified authority."""
    try:
        if (type(wire) is not dict or len(wire)!=2 or any(type(k) is not str for k in wire)
                or set(wire)!={'payload','signature'} or type(wire['signature']) is not str
                or len(wire['signature'])!=86):raise ValueError()
        p=wire['payload']
        fields={'protocol','nonce','request_digest','revision','issued_at','expires_at','approved'}
        if (type(p) is not dict or len(p)!=7 or any(type(k) is not str for k in p)
                or set(p)!=fields or type(p['protocol']) is not str
                or p['protocol']!='imortal-native-mailbox-admission-receipt-v1'
                or type(p['approved']) is not bool):raise ValueError()
        for field in ('nonce','request_digest'):
            if type(p[field]) is not str:raise ValueError()
            hex_digest(p[field])
        for field in ('revision','issued_at','expires_at'):
            if type(p[field]) is not int or not 1<=p[field]<2**63:raise ValueError()
        signature=decode64(wire['signature'])
        if len(signature)!=64:raise ValueError()
        return dict(p),signature
    except Exception:raise CustodyDenied('NATIVE_MAILBOX_RECEIPT_SCHEMA_REQUIRED') from None


class SignedNativeMailboxAdmission:
    def __init__(self, *, transport, signature_profile, clock, minimum_revision, expected_scope):
        try:
            if (type(signature_profile) is not P256SignatureProfile or signature_profile.role != 'release'
                    or not callable(getattr(transport, 'exchange', None)) or not callable(clock)
                    or type(minimum_revision) is not int or not 1 <= minimum_revision < 2**63):
                raise ValueError()
            if type(expected_scope) is not dict or any(type(k) is not str for k in expected_scope):raise ValueError()
            scope = dict(expected_scope)
            digests = {'native_grant_ref', 'info_digest', 'plan_digest', 'root_request_digest', 'operator_digest'}
            identities = {'native_pid', 'native_uid', 'creator_pid', 'creator_uid', 'worker_pid', 'worker_uid'}
            if type(scope) is not dict or set(scope) != digests | identities | {'purpose','action'}:
                raise ValueError()
            if (type(scope['purpose']) is not str or type(scope['action']) is not str
                    or scope['purpose'] != 'verification-mailbox' or scope['action'] != 'enroll'):raise ValueError()
            for key in digests:
                if type(scope[key]) is not str:raise ValueError()
                hex_digest(scope[key])
                if scope[key] == '0'*64: raise ValueError()
            for key in identities:
                if type(scope[key]) is not int or not (0 if key == 'creator_uid' else 1) <= scope[key] < 2**31:
                    raise ValueError()
            self.transport, self.key, self.clock = transport, signature_profile, clock
            self.scope, self.minimum_revision = scope, minimum_revision
            self._revision = minimum_revision
            self._monotonic = time.monotonic
            self._lock = threading.Lock()
            self._objects = (transport, signature_profile, signature_profile.key, clock, self._monotonic, self._lock)
            self._methods = (transport.exchange, signature_profile.verify, signature_profile.message)
            self._pin = (digest(scope), signature_profile.role, signature_profile.version, signature_profile.fingerprint, minimum_revision)
            self._last_time, self._last_tick = -1, -1.0
        except Exception:
            raise CustodyDenied('SIGNED_NATIVE_MAILBOX_ADMISSION_PROFILE_REQUIRED') from None

    def _profile(self):
        if (any(a is not b for a,b in zip((self.transport,self.key,self.key.key,self.clock,self._monotonic,self._lock),self._objects))
                or (self.transport.exchange,self.key.verify,self.key.message) != self._methods
                or (digest(self.scope),self.key.role,self.key.version,self.key.fingerprint,self.minimum_revision) != self._pin
                or type(self._revision) is not int or not self.minimum_revision <= self._revision < 2**63):
            raise ValueError()

    def _time(self):
        self._profile()
        now,tick = self.clock(),self._monotonic()
        if (type(now) is not int or not max(0,self._last_time) <= now < 2**63-15
                or type(tick) is not float or not math.isfinite(tick) or not max(0.0,self._last_tick) <= tick < 2**63-15):
            raise ValueError()
        self._last_time,self._last_tick = now,tick
        self._profile()
        return now,tick

    def authorize_current(self, *, channel):
        try:
            self._profile()
            acquired=self._lock.acquire(blocking=False)
        except Exception:
            raise CustodyDenied('CURRENT_SIGNED_NATIVE_MAILBOX_ADMISSION_REQUIRED') from None
        if not acquired:raise CustodyDenied('NATIVE_MAILBOX_ADMISSION_BUSY')
        try:
            try:
                started,tick = self._time()
                if type(channel) is not NativeTlsHandoff:
                    raise ValueError()
                info = channel.channel_info()
                scope = deepcopy(self.scope)
                import os
                if (channel._grant.hex() != scope['native_grant_ref'] or info['info_digest'] != scope['info_digest']
                        or channel._peer != (scope['native_pid'],scope['native_uid'])
                        or channel._creator != (scope['creator_pid'],scope['creator_uid'])
                        or (os.getpid(),os.geteuid()) != (scope['worker_pid'],scope['worker_uid'])):
                    raise ValueError()
                request = dict(protocol='imortal-native-mailbox-admission-v1',scope=scope,channel=info,
                               nonce=secrets.token_hex(32),minimum_revision=self._revision)
                expected = digest(request)
                wire = self.transport.exchange(deepcopy(request))
                payload,signature = _decode_receipt(wire)
                self.key.verify(signature,canonical(payload))
                finished,end = self._time()
                if (not 0 <= end-tick < 10 or finished-started >= 10 or type(payload) is not dict
                        or set(payload) != {'protocol','nonce','request_digest','revision','issued_at','expires_at','approved'}
                        or payload['protocol'] != 'imortal-native-mailbox-admission-receipt-v1'
                        or payload['nonce'] != request['nonce'] or payload['request_digest'] != expected
                        or any(type(payload[k]) is not int for k in ('revision','issued_at','expires_at'))
                        or not self._revision <= payload['revision'] < 2**63
                        or not started-5 <= payload['issued_at'] <= finished < payload['expires_at'] <= payload['issued_at']+15
                        or type(payload['approved']) is not bool):
                    raise ValueError()
                self._revision = payload['revision']
                if payload['approved'] is not True or channel.channel_info() != info:
                    raise ValueError()
                final,final_tick = self._time()
                if final >= payload['expires_at'] or not 0 <= final_tick-tick < 10 or final-started >= 10:
                    raise ValueError()
                return True
            except Exception:
                raise CustodyDenied('CURRENT_SIGNED_NATIVE_MAILBOX_ADMISSION_REQUIRED') from None
        finally:
            self._lock.release()
