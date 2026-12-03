"""Anchored quote-credential reservation, separate publication and revocation.

Internal protected-workload component, not an enrollment endpoint. Independent
authority must verify exact operator/session/workload/channel/policy for writes
and current quote workload/tenant/key permission for release. No accepting default.
Only first enrollment of a fresh record is supported; rotate via a fresh binding
and explicitly revoke the old one. Publication grants quote use only, not signing.
"""
import base64
from copy import deepcopy
from dataclasses import asdict
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, digest, hex_digest
from .journal import AuthorizationJournal
from .private_records import RecordScope
from .uniswap_credentials import ORIGIN, PURPOSE


class ProtectedUniswapCredentialRegistry:
    def __init__(self, *, journal, records, authority, reserved_streams):
        try:
            if (type(journal) is not AuthorizationJournal or journal.db is None
                    or not isinstance(records, AnchoredPrivateRecordRepository)
                    or type(records.journal) is not AuthorizationJournal or records.journal.db is None
                    or journal.stream == records.stream
                    or journal.path.resolve() == records.journal.path.resolve()
                    or type(reserved_streams) is not tuple or not reserved_streams
                    or len(set(reserved_streams)) != len(reserved_streams)
                    or not callable(getattr(authority, 'authorize_quote_credential', None))):
                raise ValueError()
            for stream in reserved_streams: hex_digest(stream)
            if journal.stream in reserved_streams or records.stream in reserved_streams:
                raise ValueError()
            self.journal, self.records, self.authority = journal, records, authority
            self._objects = (journal, records, authority, records.journal,
                             journal.anchor, records.journal.anchor)
            self._layout = (journal.stream, records.stream, journal.path.resolve(),
                            records.journal.path.resolve())
            self._methods = self._bound_methods()
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_CREDENTIAL_REGISTRY_REQUIRED') from None

    def _bound_methods(self):
        return (self.journal.current, self.journal._append, self.records.read,
                self.records.journal.current, self.records._id,
                self.authority.authorize_quote_credential,
                self.journal.anchor.read, self.journal.anchor.compare_and_swap,
                self.records.journal.anchor.read, self.records.journal.anchor.compare_and_swap)

    def _profile(self):
        if (any(a is not b for a, b in zip(
                (self.journal, self.records, self.authority, self.records.journal,
                 self.journal.anchor, self.records.journal.anchor), self._objects))
                or self._bound_methods() != self._methods
                or (self.journal.stream, self.records.stream, self.journal.path.resolve(),
                    self.records.journal.path.resolve()) != self._layout):
            raise ValueError()

    @staticmethod
    def _request(enrollment_ref, credential_ref):
        return dict(enrollment_ref=hex_digest(enrollment_ref), credential_ref=hex_digest(credential_ref),
                    origin=ORIGIN, purpose=PURPOSE)

    @staticmethod
    def _slot(credential_ref):
        return digest(dict(protocol='imortal-uniswap-credential-slot-v1',
                           credential_ref=hex_digest(credential_ref)))

    def _authorize(self, event, operation, authorize=None):
        self._profile()
        if operation not in ('reserve', 'stage', 'publish', 'release', 'revoke'):
            raise ValueError()
        if authorize is not None and authorize() is not True:
            raise ValueError()
        scope = RecordScope(**event['scope']); scope.validate()
        if scope.purpose != 'connection' or scope.revision != 1:
            raise ValueError()
        if self.authority.authorize_quote_credential(request=deepcopy(event['request']),
                scope=scope, operation=operation) is not True:
            raise ValueError()
        self._profile()
        if authorize is not None and authorize() is not True:
            raise ValueError()
        self._profile()
        return scope

    def _event(self, request, *, enrollment):
        self._profile()
        expected = {'credential_ref', 'origin', 'purpose'} | ({'enrollment_ref'} if enrollment else set())
        if (type(request) is not dict or set(request) != expected
                or request['origin'] != ORIGIN or request['purpose'] != PURPOSE):
            raise ValueError()
        hex_digest(request['credential_ref'])
        if enrollment: hex_digest(request['enrollment_ref'])
        event = self.journal.current(self._slot(request['credential_ref']))
        if (type(event) is not dict or set(event) !=
                {'request_id', 'state', 'binding_digest', 'request', 'scope'}
                or event['state'] not in ('quote-reserved', 'quote-active', 'quote-revoked')
                or event['request_id'] != self._slot(request['credential_ref'])
                or type(event['request']) is not dict
                or event['request'] != self._request(event['request'].get('enrollment_ref'), request['credential_ref'])
                or any(event['request'][k] != v for k, v in request.items())
                or event['binding_digest'] != digest(event['request'])):
            raise ValueError()
        return event

    def reserve(self, *, enrollment_ref, credential_ref, scope, authorize):
        try:
            if not callable(authorize) or type(scope) is not RecordScope:
                raise ValueError()
            request = self._request(enrollment_ref, credential_ref)
            event = dict(request_id=self._slot(credential_ref), state='quote-reserved',
                         binding_digest=digest(request), request=request, scope=asdict(scope))
            def current():
                self._authorize(event, 'reserve', authorize)
                if self.records.journal.current(self.records._id(scope)) is not None:
                    raise ValueError()
            current()
            def make(state):
                current()
                if event['request_id'] in state or any(
                        e.get('scope', {}).get('tenant_ref') == scope.tenant_ref
                        and e.get('scope', {}).get('record_ref') == scope.record_ref
                        or e.get('request', {}).get('enrollment_ref') == enrollment_ref
                        for e in state.values()):
                    raise ValueError()
                return deepcopy(event)
            saved = self.journal._append(make)
            current()
            if self.journal.current(event['request_id']) != saved:
                raise ValueError()
            return dict(enrollment_ref=enrollment_ref, credential_ref=credential_ref,
                        reserved=True, activated=False)
        except Exception:
            raise CustodyDenied('QUOTE_CREDENTIAL_RESERVATION_DENIED_OR_UNCERTAIN') from None

    def quote_enrollment_binding(self, request):
        try:
            event = self._event(deepcopy(request), enrollment=True)
            if event['state'] != 'quote-reserved': raise ValueError()
            scope = self._authorize(event, 'stage')
            if self.journal.current(event['request_id']) != event: raise ValueError()
            return dict(scope=scope, previous_revision=0, inactive=True)
        except Exception:
            raise CustodyDenied('CURRENT_QUOTE_ENROLLMENT_REQUIRED') from None

    def quote_enrollment_is_current(self, request):
        try: self.quote_enrollment_binding(request); return True
        except Exception: return False

    def binding_for_quote_credential(self, request):
        try:
            event = self._event(deepcopy(request), enrollment=False)
            if event['state'] != 'quote-active': raise ValueError()
            scope = self._authorize(event, 'release')
            if self.journal.current(event['request_id']) != event: raise ValueError()
            return scope
        except Exception:
            raise CustodyDenied('CURRENT_QUOTE_CREDENTIAL_REQUIRED') from None

    def quote_credential_is_current(self, request):
        try: self.binding_for_quote_credential(request); return True
        except Exception: return False

    def _check_staged_record(self, event, scope):
        value = self.records.read(scope)
        request = {k: v for k, v in event['request'].items() if k != 'enrollment_ref'}
        if (type(value) is not dict or set(value) !=
                {'protocol', 'credential_ref', 'origin', 'purpose', 'api_key_b64'}
                or value['protocol'] != 'imortal-uniswap-quote-credential-v1'
                or any(value[k] != v for k, v in request.items())
                or type(value['api_key_b64']) is not str
                or not 4 <= len(value['api_key_b64']) <= 5464):
            raise ValueError()
        key = bytearray()
        try:
            key = bytearray(base64.b64decode(value['api_key_b64'], validate=True))
            if not 1 <= len(key) <= 4096 or any(c < 33 or c > 126 for c in key):
                raise ValueError()
            offset = 2 if key[:2] == b'0x' else 0
            if len(key) - offset == 64 and all(key[i] in b'0123456789abcdefABCDEF'
                                              for i in range(offset, len(key))):
                raise ValueError()
        finally:
            key[:] = b'\0' * len(key)

    def _transition(self, *, enrollment_ref, credential_ref, authorize, operation):
        if not callable(authorize): raise ValueError()
        request = self._request(enrollment_ref, credential_ref)
        event = self._event(request, enrollment=True)
        if event['state'] not in (('quote-reserved',) if operation == 'publish'
                                  else ('quote-reserved', 'quote-active')):
            raise ValueError()
        def current():
            scope = self._authorize(event, operation, authorize)
            if operation == 'publish': self._check_staged_record(event, scope)
            self._authorize(event, operation, authorize)
        current()
        def make(state):
            current()
            if state.get(event['request_id']) != event: raise ValueError()
            return {**event, 'state': 'quote-active' if operation == 'publish' else 'quote-revoked'}
        changed = self.journal._append(make)
        current()
        if self.journal.current(event['request_id']) != changed: raise ValueError()
        return dict(credential_ref=credential_ref, quote_use_published=operation == 'publish',
                    revoked=operation == 'revoke', signing_enabled=False, erasure_complete=False)

    def publish(self, **kwargs):
        try: return self._transition(**kwargs, operation='publish')
        except Exception:
            raise CustodyDenied('QUOTE_CREDENTIAL_PUBLICATION_DENIED_OR_UNCERTAIN') from None

    def revoke(self, **kwargs):
        try: return self._transition(**kwargs, operation='revoke')
        except Exception:
            raise CustodyDenied('QUOTE_CREDENTIAL_REVOCATION_DENIED_OR_UNCERTAIN') from None
