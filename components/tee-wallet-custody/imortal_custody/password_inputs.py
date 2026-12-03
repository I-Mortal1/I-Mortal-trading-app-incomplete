"""Bounded, short-lived password input handles inside the protected process only.

No HTTP endpoint, persistence or login authority. Restart loses staged inputs;
operators must never persist them or automatically replay credential operations.
"""
import os
import threading
from .common import CustodyDenied, digest, hex_digest


class ProtectedPasswordInputs:
    def __init__(self, *, clock, maximum=128, lifetime_seconds=60):
        if type(maximum) is not int or not 1 <= maximum <= 1024 or type(lifetime_seconds) is not int or not 1 <= lifetime_seconds <= 120:
            raise CustodyDenied('INVALID_PASSWORD_INPUT_LIMITS')
        self.clock, self.maximum, self.lifetime = clock, maximum, lifetime_seconds
        self.lock = threading.Lock(); self._entries = {}; self.closed = False; self.last_time = -1

    @staticmethod
    def _subject(subject):
        if type(subject) is not dict or set(subject) != {'account_ref', 'device_ref', 'session_ref', 'grant_ref'}:
            raise CustodyDenied('EXACT_PASSWORD_SUBJECT_REQUIRED')
        for v in subject.values(): hex_digest(v)
        return digest(subject)

    def _now(self):
        value = self.clock()
        if self.closed or type(value) is not int or not self.last_time <= value < 2**63-120 or value < 0:
            raise CustodyDenied('PASSWORD_INPUT_TIME_REQUIRED')
        self.last_time = value
        return value

    @staticmethod
    def _wipe(entry):
        for value in entry['payload'].values(): value[:] = b'\0' * len(value)

    def _prune(self, now):
        for key in list(self._entries):
            if now >= self._entries[key]['expiry']:
                self._wipe(self._entries.pop(key))

    @staticmethod
    def _validate_payload(action, payload):
        expected = {'password', 'new_password'} if action == 'replace' else {'password'}
        if action not in {'create', 'verify', 'replace', 'rehash'} or type(payload) is not dict or set(payload) != expected:
            raise CustodyDenied('INVALID_PASSWORD_INPUT')
        if any(not isinstance(v, (bytes, bytearray)) or not 12 <= len(v) <= 512 for v in payload.values()):
            raise CustodyDenied('INVALID_PASSWORD_INPUT')

    def stage(self, *, subject, action, payload, authorize):
        binding = self._subject(subject)
        self._validate_payload(action, payload)
        # The callback must independently authenticate the attested native channel
        # and current bootstrap/session binding. No browser approval flag suffices.
        authorize()
        with self.lock:
            now = self._now(); self._prune(now)
            if len(self._entries) >= self.maximum or sum(e['subject'] == binding for e in self._entries.values()) >= 4:
                raise CustodyDenied('PASSWORD_INPUT_CAPACITY_BUSY')
            reference = os.urandom(32).hex()
            if reference in self._entries: raise CustodyDenied('PASSWORD_INPUT_COLLISION')
            entry = {'subject': binding, 'action': action, 'expiry': now+self.lifetime,
                     'payload': {key: bytearray(value) for key, value in payload.items()}}
            self._entries[reference] = entry
        try:
            authorize()
            with self.lock:
                if self._now() >= entry['expiry'] or self._entries.get(reference) is not entry:
                    raise CustodyDenied('PASSWORD_INPUT_EXPIRED')
            return reference
        except Exception:
            with self.lock:
                existing = self._entries.pop(reference, None)
                if existing: self._wipe(existing)
            raise CustodyDenied('PASSWORD_INPUT_AUTHORIZATION_REQUIRED') from None

    def consume(self, *, plan, subject, authorize):
        binding = self._subject(subject)
        reference = hex_digest(plan['intent_ref'])
        authorize()
        with self.lock:
            now = self._now(); self._prune(now)
            entry = self._entries.get(reference)
            if (entry is None or entry['subject'] != binding or plan.get('subject_digest') != binding
                    or plan.get('account_ref') != subject['account_ref'] or entry['action'] != plan.get('action')):
                raise CustodyDenied('PASSWORD_INPUT_NOT_CURRENT')
            self._entries.pop(reference)
        try:
            authorize()
            with self.lock:
                if self._now() >= entry['expiry']: raise CustodyDenied('PASSWORD_INPUT_EXPIRED')
            # Transfer ownership. The credential consumer must wipe every returned buffer.
            return entry['payload']
        except Exception:
            self._wipe(entry)
            raise CustodyDenied('PASSWORD_INPUT_AUTHORIZATION_REQUIRED') from None

    def close(self):
        with self.lock:
            for entry in self._entries.values(): self._wipe(entry)
            self._entries.clear(); self.closed = True
