"""Protected read-only identity projection; NOT an enrollment or signing API.

Compose inside the measured host only. The independent directory must verify
tenant ownership, approved agent membership, mapping revision and revocation.
It supplies staged validation requests through the protected token channel;
neither bearer tokens nor storage scopes are accepted from model/browser input.
This software does not deploy that directory or the native/Python adapter.
"""
import threading
import re
from dataclasses import dataclass
from imortal_custody.common import CustodyDenied, digest, hex_digest
from imortal_custody.private_records import RecordScope, PrivateRecordCodec
from imortal_custody.record_cipher import AttestedRecordCipher
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.session_validation import ProtectedSessionValidation
from imortal_custody.platform_dex_bindings import _plain, _exact

SUBJECT = {'account_ref', 'device_ref', 'session_ref', 'grant_ref'}
IDENTITY = {'accountId', 'agentId', 'ownerDeviceId', 'sessionId'}


@dataclass(frozen=True)
class ModelSessionValidationRequest:
    """Trusted factory-owned request and unconditional staged-input disposal."""
    validator: object
    arguments: dict
    dispose: object


class ProtectedModelPrincipalResolver:
    def __init__(self, *, sessions, records, directory, clock):
        try:
            if (type(sessions) is not ProtectedSessionValidation
                    or type(records) is not AnchoredPrivateRecordRepository
                    or type(records.codec) is not PrivateRecordCodec
                    or type(records.codec.cipher) is not AttestedRecordCipher
                    or not callable(clock)
                    or any(not callable(getattr(directory, n, None)) for n in
                           ('scope_for_claim', 'principal_is_current', 'validation_request'))): raise ValueError()
            journals = [sessions.authority.journal, sessions.sessions.journal,
                        sessions.members.journal, sessions.password.journal, records.journal]
            if len({j.stream for j in journals}) != 5 or len({str(j.path) for j in journals}) != 5: raise ValueError()
            self.sessions, self.records, self.directory, self.clock = sessions, records, directory, clock
            self._thread = threading.get_ident(); self._last = -1; self._busy = False
            self._objects = self._composition(); self._methods = self._bound()
        except Exception: raise CustodyDenied('MODEL_PRINCIPAL_COMPOSITION_REQUIRED') from None

    def _composition(self):
        s = self.sessions; r = self.records
        return (s, r, self.directory, self.clock, s.authority, s.sessions, s.members,
                s.password, s.inputs, s.policy, s.mfa, s.delivery, s.clock,
                r.journal, r.codec, r.codec.cipher, r.codec.authorizer, r.codec.cipher.release,
                s.authority.journal, s.sessions.journal, s.members.journal, s.password.journal)

    def _bound(self):
        return (self.sessions.apply, self.records.read, self.directory.scope_for_claim,
                self.directory.principal_is_current, self.directory.validation_request,
                self.records.codec.authorizer.authorize, self.records.codec.cipher.release.release_record_dek)

    def _profile(self):
        if (threading.get_ident() != self._thread or any(a is not b for a, b in zip(self._composition(), self._objects))
                or self._bound() != self._methods): raise ValueError()

    def _now(self):
        self._profile(); now = self.clock(); session_now = self.sessions.clock()
        if type(now) is not int or type(session_now) is not int or now != session_now or not max(0, self._last) <= now < 2**53: raise ValueError()
        self._last = now; return now

    def _validation_profile(self, validator):
        base = self.sessions
        if (type(validator) is not ProtectedSessionValidation
                or validator.apply != ProtectedSessionValidation.apply.__get__(validator)
                or any(getattr(validator, k) is not getattr(base, k) for k in ('inputs', 'mfa', 'delivery'))
                or validator.policy != base.policy
                or any(getattr(validator, k).journal is not getattr(base, k).journal
                       for k in ('authority', 'sessions', 'members', 'password'))
                or (validator.authority.policy, validator.authority._verifier.image, validator.authority._verifier.channel)
                   != (base.authority.policy, base.authority._verifier.image, base.authority._verifier.channel)
                or validator.clock() != self._now()): raise ValueError()

    def resolve(self, claim, *, authorize):
        owned = False
        try:
            self._profile()
            if self._busy or not callable(authorize): raise ValueError()
            self._busy = owned = True
            claim = _plain(claim)
            _exact(claim, {'protocol', 'account_digest', 'session_digest', 'frame_sha256', 'request_id'})
            if claim['protocol'] != 'imortal-model-principal-claim-v1': raise ValueError()
            for k in ('account_digest', 'session_digest', 'frame_sha256'): hex_digest(claim[k])
            if type(claim['request_id']) is not str or not re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', claim['request_id']): raise ValueError()
            started = self._now(); scope = record = None

            def current():
                self._profile()
                if authorize() is not True: raise ValueError()
                now = self._now()
                if now - started >= 15: raise ValueError()
                if self.directory.principal_is_current(_plain(claim),
                        None if scope is None else RecordScope(**scope.__dict__),
                        None if record is None else digest(record), now) is not True: raise ValueError()
                if authorize() is not True or self._now() - started >= 15: raise ValueError()
                if record is not None and self._now() >= record['expires_at']: raise ValueError()
                return True

            current()
            scope = self.directory.scope_for_claim(_plain(claim))
            if type(scope) is not RecordScope or scope.purpose != 'inference': raise ValueError()
            scope.validate(); current()
            record = _plain(self.records.read(scope))
            _exact(record, {'protocol', 'account_digest', 'session_digest', 'subject', 'registration_ref',
                            'session_revision', 'identity', 'expires_at'})
            if (record['protocol'] != 'imortal-model-principal-record-v1'
                    or any(record[k] != claim[k] for k in ('account_digest', 'session_digest'))): raise ValueError()
            _exact(record['subject'], SUBJECT); _exact(record['identity'], IDENTITY)
            for value in (*record['subject'].values(), record['registration_ref']): hex_digest(value)
            if any(type(v) is not str or not re.fullmatch(r'[-A-Za-z0-9_:.]{1,160}', v) for v in record['identity'].values()): raise ValueError()
            if type(record['session_revision']) is not int or not 1 <= record['session_revision'] < 2**63: raise ValueError()
            if type(record['expires_at']) is not int or not 0 <= record['expires_at'] < 2**53: raise ValueError()
            current()
            # Both validations consume fresh independent root authorizations;
            # returning a caller-supplied "current: true" is not an alternative.
            previous_validator = None
            for _ in range(2):
                prepared = self.directory.validation_request(_plain(claim), _plain(record))
                if type(prepared) is not ModelSessionValidationRequest or not callable(prepared.dispose): raise ValueError()
                try:
                    self._validation_profile(prepared.validator)
                    if prepared.validator is previous_validator: raise ValueError()
                    previous_validator = prepared.validator
                    args = _plain(prepared.arguments)
                    _exact(args, {'plan', 'challenge', 'root_receipt'})
                    if (args['challenge']['scope']['subject'] != record['subject']
                            or args['plan']['registration_ref'] != record['registration_ref']
                            or args['plan']['session_revision'] != record['session_revision']): raise ValueError()
                    current()
                    self._validation_profile(prepared.validator)
                    result = prepared.validator.apply(**args)
                finally:
                    if prepared.dispose() is not True: raise ValueError()
                if (result != dict(session_ref=record['subject']['session_ref'], revision=record['session_revision'],
                        current=True, wallet_recovery_required=False, session_issued=False, can_transact=False)): raise ValueError()
                current()
                if _plain(self.records.read(scope)) != record: raise ValueError()
                current()
            return dict(record['identity'])
        except Exception: raise CustodyDenied('MODEL_PRINCIPAL_DENIED') from None
        finally:
            if owned: self._busy = False
