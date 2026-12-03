"""Bounded one-use mailbox inputs within the approved protected process.

Not a TLS listener or attestation issuer. Only the authenticated operator transport
may supply owned buffers; the public app and agent must never receive handles.
Python buffer wiping is best effort, not proof of physical memory erasure.
"""
import secrets
import threading
import time
import math
from .common import CustodyDenied, hex_digest
from .titan_authority import ProtectedTitanRootAuthorization


class ProtectedTitanMailboxInputs:
    def __init__(self,*,clock,maximum=4,lifetime_seconds=30):
        if (not callable(clock) or type(maximum) is not int or not 1<=maximum<=16
                or type(lifetime_seconds) is not int or not 1<=lifetime_seconds<=60):
            raise CustodyDenied('MAIL_INPUT_LIMITS_REQUIRED')
        self._clock,self._maximum,self._lifetime=clock,maximum,lifetime_seconds
        self._monotonic=time.monotonic
        self._pins=(clock,maximum,lifetime_seconds,self._monotonic)
        self._lock=threading.Lock();self._entries={};self._closed=False;self._last=-1
        self._last_monotonic=-1.0;self._stop=threading.Event()
        self._worker=threading.Thread(target=self._idle_loop,name='imortal-mail-input-cleanup',daemon=True)
        try:self._worker.start()
        except Exception:
            self._closed=True;self._stop.set()
            raise CustodyDenied('MAIL_INPUT_IDLE_CLEANUP_REQUIRED') from None

    @staticmethod
    def _wipe(entry):
        value=entry['password'];value[:]=b'\0'*len(value)

    def _wipe_all_locked(self):
        for entry in self._entries.values():self._wipe(entry)
        self._entries.clear();self._closed=True;self._stop.set()

    def _idle_sweep_locked(self):
        # No wall-clock callback, root operation, journal or key service here.
        if (self._clock is not self._pins[0] or (self._maximum,self._lifetime)!=self._pins[1:3]
                or self._monotonic is not self._pins[3]):raise ValueError()
        now=self._monotonic()
        if type(now) is not float or not math.isfinite(now) or not max(0.0,self._last_monotonic)<=now<2**63-60:
            raise ValueError()
        self._last_monotonic=now
        for ref in list(self._entries):
            if now>=self._entries[ref]['monotonic_expiry']:self._wipe(self._entries.pop(ref))

    def _idle_loop(self):
        try:
            while not self._stop.wait(0.25):
                with self._lock:
                    if self._closed:return
                    self._idle_sweep_locked()
        except Exception:
            with self._lock:self._wipe_all_locked()

    def _now(self):
        try:
            now=self._clock()
            if (self._closed or self._clock is not self._pins[0]
                    or (self._maximum,self._lifetime)!=self._pins[1:3]
                    or self._stop.is_set() or not self._worker.is_alive()
                    or type(now) is not int or not max(0,self._last)<=now<2**63-60):raise ValueError()
            self._last=now
            self._idle_sweep_locked()
            for ref in list(self._entries):
                if now>=self._entries[ref]['expiry']:self._wipe(self._entries.pop(ref))
            return now
        except Exception:
            self._wipe_all_locked()
            raise CustodyDenied('MAIL_INPUT_TIME_OR_PROFILE_DENIED') from None

    @staticmethod
    def _authorize(authority):
        if type(authority) is not ProtectedTitanRootAuthorization:raise ValueError()
        plan=authority._plan
        if plan['action']!='enroll' or plan['admission_digest'] is not None:raise ValueError()
        if ProtectedTitanRootAuthorization.authorize_mailbox(authority,request=plan['request'],scope=authority._scope,operation='enroll') is not True:
            raise ValueError()

    def stage(self,*,authority,password):
        reference=None;entry=None
        try:
            if type(password) is not bytearray or not 1<=len(password)<=512 or 0 in password:raise ValueError()
            self._authorize(authority)
            with self._lock:
                now=self._now()
                if len(self._entries)>=self._maximum or any(e['authority'] is authority for e in self._entries.values()):
                    raise ValueError()
                reference=secrets.token_hex(32)
                if reference in self._entries:raise ValueError()
                entry=dict(authority=authority,plan_digest=authority._plan_hash,
                           expiry=now+self._lifetime,monotonic_expiry=self._last_monotonic+self._lifetime,
                           password=bytearray(password))
                self._entries[reference]=entry
            self._authorize(authority)
            with self._lock:
                self._now()
                if self._entries.get(reference) is not entry:raise ValueError()
            return reference
        except Exception:
            if entry is not None:
                with self._lock:
                    if self._entries.get(reference) is entry:
                        self._entries.pop(reference)
                        self._wipe(entry)
            raise CustodyDenied('PROTECTED_MAIL_INPUT_STAGING_DENIED') from None
        finally:
            if type(password) is bytearray:password[:]=b'\0'*len(password)

    def consume(self,*,authority,reference):
        entry=None
        try:
            hex_digest(reference)
            with self._lock:
                self._now();candidate=self._entries.get(reference)
                # A foreign request cannot consume another operator's input.
                if candidate is None or candidate['authority'] is not authority:raise ValueError()
                entry=self._entries.pop(reference)
            self._authorize(authority)
            with self._lock:
                if (self._now()>=entry['expiry'] or self._last_monotonic>=entry['monotonic_expiry']
                        or entry['plan_digest']!=authority._plan_hash):raise ValueError()
            self._authorize(authority)
            with self._lock:
                if self._now()>=entry['expiry'] or self._last_monotonic>=entry['monotonic_expiry']:raise ValueError()
            return entry['password']  # Transfer ownership to the wiping consumer.
        except Exception:
            if entry is not None:self._wipe(entry)
            raise CustodyDenied('PROTECTED_MAIL_INPUT_CONSUMPTION_DENIED') from None

    def discard(self,*,authority,reference):
        """Denial cleanup only; remains available after root revocation/expiry."""
        try:
            if type(authority) is not ProtectedTitanRootAuthorization:raise ValueError()
            hex_digest(reference)
            with self._lock:
                entry=self._entries.get(reference)
                if entry is None:return False
                if entry['authority'] is not authority:raise ValueError()
                self._entries.pop(reference);self._wipe(entry)
                return True
        except Exception:raise CustodyDenied('PROTECTED_MAIL_INPUT_DISCARD_DENIED') from None

    def close(self):
        self._stop.set()
        with self._lock:self._wipe_all_locked()
        if self._worker is not threading.current_thread():self._worker.join(timeout=1)
