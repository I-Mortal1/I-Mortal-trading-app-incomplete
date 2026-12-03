"""Public signed admission for a specific native TLS handoff and staging plan.

No authority issuer, credential input, root consumption or TLS compatibility
adapter. A deployment controller must supply independently approved scope/pins.
This verifier does not make the SSL-only enrollment factory accept native IPC.
"""
from types import MethodType
import math
import secrets
import threading
import time
from .attestation import decode64
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from .I_Mortal_public_signature_profile import P256SignatureProfile
from .native_tls_handoff import NativeTlsHandoff


class SignedNativeUniswapAdmission:
    def __init__(self, *, transport, signature_profile, clock, minimum_revision, expected_scope):
        try:
            scope = snapshot_public_json(expected_scope)
            if (type(signature_profile) is not P256SignatureProfile or signature_profile.role != 'release'
                    or not callable(getattr(transport, 'exchange', None)) or not callable(clock)
                    or type(minimum_revision) is not int or not 1 <= minimum_revision < 2**63):
                raise ValueError()
            digests = {'native_grant_ref', 'info_digest', 'plan_digest', 'root_request_digest', 'operator_digest'}
            identities = {'native_pid', 'native_uid', 'creator_pid', 'creator_uid', 'worker_pid', 'worker_uid'}
            if type(scope) is not dict or set(scope) != digests | identities:
                raise ValueError()
            for key in digests:
                hex_digest(scope[key])
                if scope[key] == '0'*64: raise ValueError()
            for key in identities:
                if type(scope[key]) is not int or not (0 if key == 'creator_uid' else 1) <= scope[key] < 2**31:
                    raise ValueError()
            self.transport, self.key, self.clock = transport, signature_profile, clock
            self.scope, self.minimum_revision = scope, minimum_revision
            self._revision = minimum_revision
            self._monotonic = time.monotonic
            self._objects = (transport, signature_profile, signature_profile.key, clock, self._monotonic)
            self._methods = (transport.exchange, signature_profile.verify, signature_profile.message)
            self._pin = (digest(scope), signature_profile.role, signature_profile.version, signature_profile.fingerprint, minimum_revision)
            self._last_time, self._last_tick = -1, -1.0
            self._lock = threading.Lock()
        except Exception:
            raise CustodyDenied('SIGNED_NATIVE_ADMISSION_PROFILE_REQUIRED') from None

    def _profile(self):
        def same(actual,pinned):
            return actual is pinned or (type(actual) is MethodType and type(pinned) is MethodType
                and actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__)
        if (type(self._objects) is not tuple or len(self._objects)!=5
                or any(a is not b for a,b in zip((self.transport,self.key,self.key.key,self.clock,self._monotonic),self._objects))
                or type(self._methods) is not tuple or len(self._methods)!=3
                or not all(same(a,b) for a,b in zip((self.transport.exchange,self.key.verify,self.key.message),self._methods))):
            raise ValueError()
        scope=snapshot_public_json(self.scope)
        current=(digest(scope),self.key.role,self.key.version,self.key.fingerprint,self.minimum_revision)
        if (any(type(v) is not str for v in current[:4]) or type(current[4]) is not int
                or type(self._pin) is not tuple or len(self._pin)!=5
                or any(type(v) is not str for v in self._pin[:4]) or type(self._pin[4]) is not int
                or current != self._pin
                or type(self._revision) is not int or not self.minimum_revision <= self._revision < 2**63):
            raise ValueError()

    def _time(self):
        self._profile()
        clock,monotonic=self.clock,self._monotonic
        now=clock()
        self._profile()
        tick=monotonic()
        self._profile()
        if (type(now) is not int or not max(0,self._last_time) <= now < 2**63-15
                or type(tick) is not float or not math.isfinite(tick) or not max(0.0,self._last_tick) <= tick < 2**63-15):
            raise ValueError()
        self._last_time,self._last_tick = now,tick
        self._profile()
        return now,tick

    def authorize_current(self, *, channel):
        with self._lock:
            try:
                started,tick = self._time()
                if type(channel) is not NativeTlsHandoff:
                    raise ValueError()
                info = channel.channel_info()
                scope = snapshot_public_json(self.scope)
                import os
                if (channel._grant.hex() != scope['native_grant_ref'] or info['info_digest'] != scope['info_digest']
                        or channel._peer != (scope['native_pid'],scope['native_uid'])
                        or channel._creator != (scope['creator_pid'],scope['creator_uid'])
                        or (os.getpid(),os.geteuid()) != (scope['worker_pid'],scope['worker_uid'])):
                    raise ValueError()
                request = dict(protocol='imortal-native-uniswap-admission-v1',scope=scope,channel=info,
                               nonce=secrets.token_hex(32),minimum_revision=self._revision)
                expected = digest(request)
                wire = self.transport.exchange(snapshot_public_json(request))
                # Validate the bounded primitive schema BEFORE cloning/encoding a
                # provider response. Never invoke its __deepcopy__ or descriptors.
                if (type(wire) is not dict or len(wire) != 2 or any(type(k) is not str for k in wire)
                        or set(wire) != {'payload','signature'}
                        or type(wire['signature']) is not str or len(wire['signature']) != 86):
                    raise ValueError()
                payload = wire['payload']
                if (type(payload) is not dict or len(payload) != 7 or any(type(k) is not str for k in payload)
                        or set(payload) != {'protocol','nonce','request_digest','revision','issued_at','expires_at','approved'}
                        or any(type(payload[k]) is not str for k in ('protocol','nonce','request_digest'))
                        or any(len(payload[k]) > 128 for k in ('protocol','nonce','request_digest'))
                        or any(type(payload[k]) is not int for k in ('revision','issued_at','expires_at'))
                        or any(not 0 <= payload[k] < 2**63 for k in ('revision','issued_at','expires_at'))
                        or type(payload['approved']) is not bool):
                    raise ValueError()
                payload = dict(payload)
                self.key.verify(decode64(wire['signature']),canonical(payload))
                finished,end = self._time()
                if (not 0 <= end-tick < 10 or finished-started >= 10 or type(payload) is not dict
                        or set(payload) != {'protocol','nonce','request_digest','revision','issued_at','expires_at','approved'}
                        or payload['protocol'] != 'imortal-native-uniswap-admission-receipt-v1'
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
                raise CustodyDenied('CURRENT_SIGNED_NATIVE_ADMISSION_REQUIRED') from None
