"""Fresh signed release-status verification; public keys and fingerprints only.

No authority server, private signing key, TLS transport or approving fallback.
The independent authority must maintain durable current/revocation state. The
in-process revision floor is additional protection, not durable rollback proof.
"""
import math
import secrets
import threading
import time
from urllib.parse import urlsplit
from .attestation import decode64
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from .I_Mortal_public_signature_profile import P256SignatureProfile


class SignedChannelReleaseAuthority:
    def __init__(self, *, transport, signature_profile, clock, minimum_revision):
        try:
            if (type(signature_profile) is not P256SignatureProfile
                    or signature_profile.role!='release' or not callable(clock)
                    or not callable(getattr(transport,'exchange',None))
                    or type(minimum_revision) is not int or not 1<=minimum_revision<2**63):raise ValueError()
            self.transport,self.key,self.clock=transport,signature_profile,clock
            self.minimum_revision=minimum_revision
            self._monotonic=time.monotonic
            self._objects=(transport,signature_profile,signature_profile.key,clock,self._monotonic)
            self._methods=(transport.exchange,signature_profile.verify,signature_profile.message)
            self._profile_pin=(signature_profile.role,signature_profile.version,signature_profile.fingerprint,minimum_revision)
            self._revision=minimum_revision;self._last_time=-1;self._last_tick=-1.0
            self._lock=threading.Lock()
        except Exception:raise CustodyDenied('PINNED_RELEASE_STATUS_PROFILE_REQUIRED') from None

    def _profile(self):
        objects=(self.transport,self.key,self.key.key,self.clock,self._monotonic)
        if (any(a is not b for a,b in zip(objects,self._objects))
                or (self.transport.exchange,self.key.verify,self.key.message)!=self._methods
                or (self.key.role,self.key.version,self.key.fingerprint,self.minimum_revision)!=self._profile_pin):raise ValueError()

    def _time(self):
        self._profile()
        now,tick=self.clock(),self._monotonic()
        if (type(now) is not int or not max(0,self._last_time)<=now<2**63-15
                or type(tick) is not float or not math.isfinite(tick)
                or not max(0.0,self._last_tick)<=tick<2**63-15):raise ValueError()
        self._last_time,self._last_tick=now,tick
        self._profile()
        return now,tick

    def verify_current(self, *, origin, release_digest, policy_digest, workload_digest,
                       channel_spki_digest, now):
        # Serializes requests/revision updates. No cached approval or retry.
        with self._lock:
            try:
                started,tick=self._time()
                if type(now) is not int or not started-5<=now<=started:raise ValueError()
                u=urlsplit(origin)
                if (u.scheme!='https' or not u.hostname or u.username or u.password
                        or u.path not in ('','/') or u.query or u.fragment):raise ValueError()
                if u.port is not None and not 1<=u.port<=65535:raise ValueError()
                binding=dict(origin=origin,release_digest=hex_digest(release_digest),
                    policy_digest=hex_digest(policy_digest),workload_digest=hex_digest(workload_digest),
                    channel_spki_digest=hex_digest(channel_spki_digest))
                request=dict(protocol='imortal-channel-release-status-v1',binding=binding,
                    nonce=secrets.token_hex(32),minimum_revision=self._revision)
                expected=digest(request);nonce=request['nonce']
                # Reject object hooks/subclasses before encoding or inspecting
                # untrusted transport data. This copy supplies no authority.
                wire=snapshot_public_json(self.transport.exchange(snapshot_public_json(request)))
                if type(wire) is not dict or len(canonical(wire))>65536:raise ValueError()
                if (set(wire)!={'payload','signature'} or type(wire['signature']) is not str
                        or len(wire['signature'])!=86):raise ValueError()
                p=wire['payload']
                self.key.verify(decode64(wire['signature']),canonical(p))
                finished,end=self._time()
                if (not 0<=end-tick<10 or finished-started>=10
                        or type(p) is not dict
                        or set(p)!={'protocol','nonce','request_digest','revision','issued_at','expires_at','approved'}
                        or p['protocol']!='imortal-channel-release-status-receipt-v1'
                        or p['nonce']!=nonce or p['request_digest']!=expected
                        or any(type(p[k]) is not int for k in ('revision','issued_at','expires_at'))
                        or not self._revision<=p['revision']<2**63
                        or not started-5<=p['issued_at']<=finished<p['expires_at']<=p['issued_at']+15
                        or type(p['approved']) is not bool):raise ValueError()
                self._revision=p['revision']  # Also retain a signed revocation's revision.
                if p['approved'] is not True:raise ValueError()
                return True
            except Exception:raise CustodyDenied('CURRENT_SIGNED_RELEASE_STATUS_REQUIRED') from None
