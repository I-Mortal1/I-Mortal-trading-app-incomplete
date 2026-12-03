"""Encrypted, independently anchored session persistence for a protected issuer.

Storage only: callers must obtain fresh login/device evidence before creation or
transition. No token publication, credential generation or login endpoint here.
The bounded journal is a pilot integration store, not a production HA database.
"""
from dataclasses import asdict
from .authentication_login_write_guard import InitialLoginWriteGuard
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .private_records import RecordScope
from .registration_tee import RegistrationTeeAuthority
from .session_policy import SessionBinding, SessionState


class ProtectedSessionStore:
    def __init__(self, *, journal, authority, codec, resolve_scope):
        if type(authority) is not RegistrationTeeAuthority or journal is authority.journal:
            raise CustodyDenied('PROTECTED_SESSION_STORE_REQUIRED')
        if journal.stream == authority.journal.stream:
            raise CustodyDenied('DEDICATED_SESSION_STREAM_REQUIRED')
        self.journal, self.authority, self.codec = journal, authority, codec
        self.resolve_scope = resolve_scope

    @staticmethod
    def slot(session_ref):
        return digest({'protocol':'imortal-session-slot-v1', 'session_ref':hex_digest(session_ref)})

    def _scope(self, session_ref, revision):
        scope = self.resolve_scope(session_ref, revision)
        if (type(scope) is not RecordScope or type(scope.purpose) is not str or type(scope.revision) is not int or scope.purpose != 'profile' or scope.revision != revision):
            raise CustodyDenied('INVALID_SESSION_RECORD_SCOPE')
        scope.validate()
        return scope

    def _load(self, session_ref):
        event = self.journal.current(self.slot(session_ref))
        if event is None:
            return None, None
        if (set(event) != {'request_id','state','revision','operation_id','envelope'}
                or event['state'] != 'login-session' or type(event['revision']) is not int):
            raise CustodyDenied('INVALID_SESSION_RECORD')
        commit = self.authority.journal.current(event['operation_id'])
        if not commit or commit['state'] != 'signed' or commit['signature_digest'] != digest(event):
            raise CustodyDenied('SESSION_COMMIT_UNCERTAIN')
        value = self.codec.open(self._scope(session_ref, event['revision']), event['envelope'])
        if set(value) != set(SessionState.__dataclass_fields__):
            raise CustodyDenied('INVALID_SESSION_RECORD')
        value['binding'] = SessionBinding(**value['binding'])
        state = SessionState(**value)
        if state.binding.session_ref != session_ref or state.revision != event['revision']:
            raise CustodyDenied('INVALID_SESSION_RECORD')
        return event, state

    def is_current(self,event):
        return self.journal.current(event['request_id']) == event

    @staticmethod
    def write_plan(*, state, previous, intent_ref):
        hex_digest(intent_ref)
        if type(state) is not SessionState or (previous is not None and type(previous) is not SessionState):
            raise CustodyDenied('INVALID_SESSION_STATE')
        if previous is None:
            if state.revision != 1 or state.revoked:
                raise CustodyDenied('INVALID_SESSION_CREATION')
        elif (previous.revoked or state.binding != previous.binding or state.revision != previous.revision+1
                or state.policy_digest != previous.policy_digest or state.issued_at != previous.issued_at
                or state.absolute_expiry != previous.absolute_expiry or state.touched_at < previous.touched_at):
            raise CustodyDenied('INVALID_SESSION_SUCCESSOR')
        return {'protocol':'imortal-session-write-v1', 'session_ref':state.binding.session_ref,
                'intent_ref':intent_ref, 'state_digest':digest(asdict(state)),
                'previous_digest':digest(asdict(previous)) if previous else None}

    def save(self, *, state, previous, intent_ref, challenge, root_receipt):
        """Atomic revision CAS. Uncertain root/anchor commits must never be retried."""
        return self._save(state=state, previous=previous, intent_ref=intent_ref,
                          challenge=challenge, root_receipt=root_receipt, guard=None)

    def save_initial_login(self, *, state, intent_ref, challenge, root_receipt, guard):
        if type(guard) is not InitialLoginWriteGuard:
            raise CustodyDenied('INITIAL_LOGIN_WRITE_GUARD_REQUIRED')
        return self._save(state=state, previous=None, intent_ref=intent_ref,
                          challenge=challenge, root_receipt=root_receipt, guard=guard)

    def _save(self, *, state, previous, intent_ref, challenge, root_receipt, guard):
        if guard is not None:
            challenge, root_receipt = snapshot_public_json([challenge, root_receipt])
        plan = self.write_plan(state=state, previous=previous, intent_ref=intent_ref)
        subject = {k:getattr(state.binding,k) for k in ('account_ref','device_ref','session_ref','grant_ref')}
        if challenge['scope']['subject'] != subject or challenge['scope']['operation'] != 'record.write':
            raise CustodyDenied('SESSION_ROOT_SCOPE_REQUIRED')
        if guard is not None:
            InitialLoginWriteGuard.revalidate(guard, plan=plan, challenge=challenge)
        operation = self.authority.consume(challenge, root_receipt, resource_digest=digest(plan))
        committed = None
        try:
            def authorize():
                if committed is None:
                    self.authority.revalidate(operation)
                else:
                    self.authority.revalidate_completed(operation, result_digest=committed)
                if guard is not None:
                    InitialLoginWriteGuard.revalidate(guard, plan=plan, challenge=challenge)
            authorize()
            old, loaded = self._load(state.binding.session_ref)
            if loaded != previous:
                raise CustodyDenied('SESSION_COMPARE_AND_SWAP_CONFLICT')
            authorize()
            envelope = self.codec.seal(self._scope(state.binding.session_ref,state.revision), asdict(state))
            event = {'request_id':self.slot(state.binding.session_ref), 'state':'login-session',
                     'revision':state.revision, 'operation_id':operation['request_id'], 'envelope':envelope}
            def append(rows):
                if rows.get(event['request_id']) != old:
                    raise CustodyDenied('SESSION_COMPARE_AND_SWAP_CONFLICT')
                authorize()
                return event
            self.journal._append(append)
            authorize()
            if self.journal.current(event['request_id']) != event:
                raise CustodyDenied('SESSION_COMPARE_AND_SWAP_CONFLICT')
            self.authority.finish(operation, result_digest=digest(event))
            committed = digest(event)
            authorize()
            if self.journal.current(event['request_id']) != event:
                raise CustodyDenied('SESSION_COMPARE_AND_SWAP_CONFLICT')
            return {'session_ref':state.binding.session_ref, 'revision':state.revision,
                    'revoked':state.revoked, 'session_issued':False, 'can_transact':False}
        except Exception:
            try:
                self.authority.finish(operation)
            except Exception:
                pass
            raise CustodyDenied('SESSION_WRITE_DENIED_OR_UNCERTAIN') from None

    def read(self, *, session_ref, subject, intent_ref, challenge, root_receipt):
        """Protected issuer-only state read. Never expose state/token hashes to UI."""
        hex_digest(session_ref); hex_digest(intent_ref)
        plan = {'protocol':'imortal-session-read-v1', 'session_ref':session_ref, 'subject_digest':digest(subject), 'intent_ref':intent_ref}
        if (challenge['scope']['subject'] != subject or challenge['scope']['operation'] != 'record.read'
                or subject['session_ref'] != session_ref):
            raise CustodyDenied('SESSION_ROOT_SCOPE_REQUIRED')
        operation = self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        try:
            self.authority.revalidate(operation)
            event, state = self._load(session_ref)
            if state is None or any(getattr(state.binding,k) != v for k,v in subject.items()):
                raise CustodyDenied('SESSION_NOT_CURRENT')
            self.authority.revalidate(operation)
            if self.journal.current(self.slot(session_ref)) != event:
                raise CustodyDenied('SESSION_COMPARE_AND_SWAP_CONFLICT')
            result_digest = digest(asdict(state))
            self.authority.finish(operation,result_digest=result_digest)
            self.authority.revalidate_completed(operation,result_digest=result_digest)
            if self.journal.current(self.slot(session_ref)) != event:
                raise CustodyDenied('SESSION_COMPARE_AND_SWAP_CONFLICT')
            return state
        except Exception:
            try:
                self.authority.finish(operation)
            except Exception:
                pass
            raise CustodyDenied('SESSION_READ_DENIED_OR_UNCERTAIN') from None
