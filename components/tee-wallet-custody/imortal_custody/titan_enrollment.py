"""Internal mailbox enrollment/registry; requires real independent policy services.

No password prompt, HTTP endpoint, environment import or cloud deployment. Call
only from an authenticated operator channel inside the approved protected host.
"""
import base64
from dataclasses import asdict
from types import MethodType
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .journal import AuthorizationJournal
from .private_records import RecordScope, snapshot_record_scope
from .anchored_records import AnchoredPrivateRecordRepository
from .titan_email import HOST, PORT, NO_REPLY


class ProtectedTitanMailboxRegistry:
    def __init__(self, *, journal, records, authority):
        try:
            if (type(journal) is not AuthorizationJournal or journal.db is None
                    or not isinstance(records, AnchoredPrivateRecordRepository)
                    or journal.stream == records.stream
                    or not callable(getattr(authority, 'authorize_mailbox', None))):
                raise ValueError()
            self.journal, self.records, self.authority = journal, records, authority
            self._objects = (journal, records, authority)
            self._methods = (journal.current, journal._append, records.save, records.read,
                             authority.authorize_mailbox)
        except Exception:
            raise CustodyDenied('PROTECTED_MAILBOX_REGISTRY_REQUIRED') from None

    def _check(self, request, scope, operation):
        request=snapshot_public_json(request);scope=snapshot_record_scope(scope)
        operation=snapshot_public_json(operation)
        objects,methods=self._objects,self._methods
        def same(a,b):
            return a is b or(type(a) is MethodType and type(b) is MethodType
                and a.__self__ is b.__self__ and a.__func__ is b.__func__)
        def profile():
            if(type(objects) is not tuple or len(objects)!=3 or type(methods) is not tuple or len(methods)!=5
                    or self._objects is not objects or self._methods is not methods
                    or any(a is not b for a,b in zip((self.journal,self.records,self.authority),objects))
                    or not all(same(a,b)for a,b in zip((self.journal.current,self.journal._append,
                        self.records.save,self.records.read,self.authority.authorize_mailbox),methods))):raise ValueError()
        profile()
        if type(operation) is not str or operation not in ('enroll','release','revoke'):raise ValueError()
        if (type(request) is not dict or set(request) != {'credential_ref', 'host', 'port', 'sender', 'purpose'}
                or request['host'] != HOST or type(request['port']) is not int or request['port'] != PORT
                or request['sender'] != NO_REPLY or request['purpose'] != 'verification-mailbox'):
            raise ValueError()
        hex_digest(request['credential_ref'])
        if type(scope) is not RecordScope or type(scope.purpose) is not str or scope.purpose != 'connection': raise ValueError()
        scope.validate()
        pinned_scope=snapshot_record_scope(scope)
        # Must independently verify operator authority for enroll/revoke; current
        # workload/root/key/disclosure policy for release. No caller approval flag.
        if methods[4](request=snapshot_public_json(request), scope=scope,
                                            operation=operation) is not True: raise ValueError()
        profile()
        if snapshot_record_scope(scope)!=pinned_scope:raise ValueError()

    def _slot(self, request):
        return digest({'protocol': 'imortal-mailbox-registry-slot-v1',
                       'credential_ref': hex_digest(request['credential_ref'])})

    def _binding(self, request):
        event = snapshot_public_json(self.journal.current(self._slot(request)))
        if (type(event) is not dict or set(event) != {'request_id', 'state', 'binding_digest', 'scope'}
                or event['state'] != 'mailbox-active' or event['binding_digest'] != digest(request)):
            raise ValueError()
        scope = RecordScope(**event['scope'])
        self._check(request, scope, 'release')
        if snapshot_public_json(self.journal.current(self._slot(request))) != event: raise ValueError()
        return scope

    def binding_for_mailbox(self, request):
        try: return self._binding(snapshot_public_json(request))
        except Exception: raise CustodyDenied('CURRENT_MAILBOX_BINDING_REQUIRED') from None

    def mailbox_is_current(self, request):
        try: self._binding(snapshot_public_json(request)); return True
        except Exception: return False

    def enroll(self, *, credential_ref, scope, password, authorize):
        """Consumes an owned mailbox-password buffer, even if enrollment fails.

        Data commit precedes registry publication. Uncertainty leaves no usable
        binding; do not retry automatically or adopt an orphaned encrypted record.
        """
        try:
            scope=snapshot_record_scope(scope)
            request = dict(credential_ref=credential_ref, host=HOST, port=PORT,
                           sender=NO_REPLY, purpose='verification-mailbox')
            request=snapshot_public_json(request)
            def current():
                if not callable(authorize) or authorize() is False: raise ValueError()
                self._check(request, scope, 'enroll')
                if authorize() is False: raise ValueError()
            current()
            if (type(password) is not bytearray or not 1 <= len(password) <= 512
                    or b'\0' in password or scope.revision != 1): raise ValueError()
            slot = self._slot(request)
            if self.journal.current(slot) is not None: raise ValueError()
            value = dict(protocol='imortal-titan-mailbox-credential-v1', **request,
                         password_b64=base64.b64encode(password).decode('ascii'))
            self.records.save(scope, value, previous_revision=0); current()
            if self.records.read(scope) != value: raise ValueError()
            current()
            def make(state):
                current()
                if slot in state: raise ValueError()
                return dict(request_id=slot, state='mailbox-active',
                            binding_digest=digest(request), scope=asdict(scope))
            event = self.journal._append(make); current()
            if self.journal.current(slot) != event: raise ValueError()
            return {'credential_ref': credential_ref, 'enrolled': True, 'smtp_authenticated': False}
        except Exception:
            raise CustodyDenied('MAILBOX_ENROLLMENT_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            if type(password) is bytearray: password[:] = b'\0' * len(password)

    def revoke(self, *, request, authorize):
        try:
            request = snapshot_public_json(request); slot = self._slot(request)
            event = self.journal.current(slot)
            if not event or event.get('state') != 'mailbox-active': raise ValueError()
            scope = RecordScope(**event['scope'])
            def current():
                if not callable(authorize) or authorize() is False: raise ValueError()
                self._check(request, scope, 'revoke')
                if event['binding_digest'] != digest(request) or authorize() is False: raise ValueError()
            current()
            def make(state):
                current()
                if state.get(slot) != event: raise ValueError()
                return {**event, 'state': 'mailbox-revoked'}
            revoked = self.journal._append(make); current()
            if self.journal.current(slot) != revoked: raise ValueError()
            return {'credential_ref': request['credential_ref'], 'revoked': True,
                    'erasure_complete': False}
        except Exception:
            raise CustodyDenied('MAILBOX_REVOCATION_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
