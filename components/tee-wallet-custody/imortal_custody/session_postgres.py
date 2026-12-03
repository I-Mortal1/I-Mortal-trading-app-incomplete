"""Ciphertext SQL session adapter, not an issuer or independent root authority.

The protected caller supplies current account generation, scope, trusted clock,
policy and independently committed ciphertext fingerprints. Never expose this
adapter, state objects or token digests to browser code. No bearer tokens here.
"""
import base64
from dataclasses import asdict, replace
from copy import deepcopy
from .common import CustodyDenied, digest, hex_digest
from .private_records import RecordScope
from .session_policy import SessionState, SessionBinding, SessionPolicy
from .session_store import ProtectedSessionStore
from .sql_transaction_state import require_idle_transaction, require_revision_acknowledgement, sql_uuid, sql_record_bytes


class SessionCiphertextPostgresRepository:
    def __init__(self, *, connection, codec):
        self.connection, self.codec = connection, codec

    @staticmethod
    def _scope(scope):
        if type(scope) is not RecordScope or type(scope.purpose) is not str or scope.purpose != 'profile':
            raise CustodyDenied('INVALID_SESSION_RECORD_SCOPE')
        scope.validate()

    def _context(self, account_ref):
        self.connection.execute("SELECT set_config('imortal.account_ref',%s,true)",(hex_digest(account_ref),))

    def _read_envelope(self, *, scope, subject, account_revision, expected_envelope_digest):
        # The independently supplied fingerprint is mandatory, never DB-derived.
        expected=hex_digest(expected_envelope_digest)
        row=self.connection.execute('''SELECT r.tenant_ref,r.key_ref,r.revision,r.nonce,r.ciphertext,
 s.account_revision,s.idle_expires,s.absolute_expires,s.closed,p.revision
 FROM imortal_auth.sessions s
 JOIN imortal_auth.records r ON r.record_ref=s.record_ref AND r.account_ref=s.account_ref
 JOIN imortal_auth.accounts a ON a.account_ref=s.account_ref
 JOIN imortal_auth.records p ON p.record_ref=a.profile_record_ref AND p.account_ref=a.account_ref
 WHERE s.account_ref=%s AND s.session_ref=%s AND s.record_ref=%s''',
            (bytes.fromhex(hex_digest(subject['account_ref'])),bytes.fromhex(hex_digest(subject['session_ref'])),scope.record_ref)).fetchone()
        if (type(row) is not tuple or len(row) != 10
                or any(type(row[i]) is not int or not 1 <= row[i] < 2**63 for i in (2,5,9))
                or any(type(row[i]) is not int or not 0 <= row[i] < 2**63 for i in (6,7))
                or type(row[8]) is not bool):
            raise CustodyDenied('SESSION_DATABASE_ROW_INVALID')
        tenant_ref=sql_uuid(row[0]);key_ref=sql_uuid(row[1])
        if tenant_ref != scope.tenant_ref or row[5] != account_revision or row[9] != account_revision:
            raise CustodyDenied('SESSION_ACCOUNT_NOT_CURRENT')
        envelope=dict(format=1,tenant_ref=tenant_ref,record_ref=scope.record_ref,key_ref=key_ref,revision=row[2],
            nonce=base64.b64encode(sql_record_bytes(row[3],nonce=True)).decode(),ciphertext=base64.b64encode(sql_record_bytes(row[4])).decode())
        if digest(envelope) != expected: raise CustodyDenied('SESSION_ENVELOPE_NOT_CURRENT')
        if envelope['revision']!=scope.revision or envelope['key_ref']!=scope.key_ref:
            raise CustodyDenied('SESSION_METADATA_MISMATCH')
        return envelope,row

    def _load(self, *, scope, subject, account_revision, expected_envelope_digest):
        envelope,row=self._read_envelope(scope=scope,subject=subject,account_revision=account_revision,
                                         expected_envelope_digest=expected_envelope_digest)
        value=self.codec.open(scope,envelope)
        if type(value) is not dict or set(value) != set(SessionState.__dataclass_fields__):
            raise CustodyDenied('INVALID_SESSION_RECORD')
        value['binding']=SessionBinding(**value['binding'])
        state=SessionState(**value)
        if (state.revision != scope.revision or any(getattr(state.binding,k) != v for k,v in subject.items())
                or (state.idle_expiry,state.absolute_expiry,state.revoked) != (row[6],row[7],row[8])):
            raise CustodyDenied('SESSION_METADATA_MISMATCH')
        return state

    @staticmethod
    def _subject(subject):
        if type(subject) is not dict or set(subject) != {'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('INVALID_SESSION_SUBJECT')
        for item in subject.values():hex_digest(item)

    def read(self, *, scope, subject, account_revision, expected_envelope_digest):
        subject=deepcopy(subject)
        self._scope(scope);self._subject(subject)
        if type(account_revision) is not int or not 1<=account_revision<2**63:
            raise CustodyDenied('INVALID_ACCOUNT_REVISION')
        require_idle_transaction(self.connection)
        self.codec._authorize(scope,'open')
        try:
            require_idle_transaction(self.connection)
            with self.connection.transaction():
                self._context(subject['account_ref'])
                state=self._load(scope=scope,subject=subject,account_revision=account_revision,
                                 expected_envelope_digest=expected_envelope_digest)
                self.codec._authorize(scope,'open')
            self.codec._authorize(scope,'open')
            return state
        except Exception:raise CustodyDenied('SESSION_DATABASE_READ_DENIED') from None

    def verify_committed_write(self, *, scope, state, account_revision, expected_envelope_digest):
        """Ciphertext/metadata only; never decrypt or return a session credential."""
        self._scope(scope)
        if type(state) is not SessionState or scope.revision!=state.revision:
            raise CustodyDenied('INVALID_SESSION_STATE')
        state.__post_init__()
        if type(account_revision) is not int or not 1<=account_revision<2**63:
            raise CustodyDenied('INVALID_ACCOUNT_REVISION')
        expected=hex_digest(expected_envelope_digest)
        subject={k:getattr(state.binding,k) for k in ('account_ref','device_ref','session_ref','grant_ref')}
        self._subject(subject)
        require_idle_transaction(self.connection)
        self.codec._authorize(scope,'seal')
        try:
            require_idle_transaction(self.connection)
            with self.connection.transaction():
                self._context(subject['account_ref'])
                _,row=self._read_envelope(scope=scope,subject=subject,account_revision=account_revision,
                    expected_envelope_digest=expected)
                if (state.idle_expiry,state.absolute_expiry,state.revoked)!=(row[6],row[7],row[8]):
                    raise ValueError()
                self.codec._authorize(scope,'seal')
            self.codec._authorize(scope,'seal')
            return True
        except Exception:
            raise CustodyDenied('SESSION_DATABASE_WRITE_READBACK_UNCERTAIN_DO_NOT_RETRY') from None

    def save(self, *, scope, state, previous, account_revision, policy, now, maximum_sessions,
             operation_ref, previous_envelope_digest=None, check_initial_login_write=None):
        if check_initial_login_write is not None and (previous is not None or not callable(check_initial_login_write)):
            raise CustodyDenied('INVALID_INITIAL_LOGIN_WRITE_CHECK')
        self._scope(scope)
        ProtectedSessionStore.write_plan(state=state,previous=previous,intent_ref=operation_ref)
        if (scope.revision != state.revision or type(policy) is not SessionPolicy or state.policy_digest != policy.fingerprint
                or type(now) is not int or not 0<=now<2**63 or now < state.touched_at or now >= min(state.idle_expiry,state.absolute_expiry)
                or type(account_revision) is not int or not 1<=account_revision<2**63
                or type(maximum_sessions) is not int or not 1<=maximum_sessions<=64
                or state.absolute_expiry != state.issued_at+policy.absolute_seconds):
            raise CustodyDenied('INVALID_SESSION_PERSISTENCE_POLICY')
        if previous is None:
            if previous_envelope_digest is not None or state.issued_at != state.touched_at or state.idle_expiry != state.issued_at+policy.idle_seconds:
                raise CustodyDenied('INVALID_SESSION_CREATION')
        else:
            hex_digest(previous_envelope_digest)
            if now >= min(previous.idle_expiry,previous.absolute_expiry):raise CustodyDenied('SESSION_NOT_CURRENT')
            if state.revoked:
                if state.idle_expiry != previous.idle_expiry or state.token_digest != previous.token_digest:
                    raise CustodyDenied('INVALID_SESSION_LOGOUT')
            elif (state.token_digest == previous.token_digest or state.idle_expiry != min(state.touched_at+policy.idle_seconds,state.absolute_expiry)):
                raise CustodyDenied('INVALID_SESSION_ROTATION')
        subject={k:getattr(state.binding,k) for k in ('account_ref','device_ref','session_ref','grant_ref')}
        require_idle_transaction(self.connection)
        envelope=self.codec.seal(scope,asdict(state))
        try:
            require_idle_transaction(self.connection)
            with self.connection.transaction():
                self._context(subject['account_ref'])
                self.codec._authorize(scope,'seal')
                tenant=self.connection.execute('SELECT tenant_ref FROM imortal_auth.accounts WHERE account_ref=%s',
                    (bytes.fromhex(subject['account_ref']),)).fetchone()
                if type(tenant) is not tuple or len(tenant) != 1 or sql_uuid(tenant[0]) != scope.tenant_ref:raise ValueError()
                if previous is not None:
                    loaded=self._load(scope=replace(scope,revision=previous.revision),subject=subject,
                        account_revision=account_revision,expected_envelope_digest=previous_envelope_digest)
                    if loaded != previous:raise ValueError()
                # Revalidate the protected login lease after sealing and SQL setup.
                if check_initial_login_write is not None:
                    check_initial_login_write()
                row=self.connection.execute('SELECT imortal_auth.write_session(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                    (bytes.fromhex(subject['account_ref']),account_revision,bytes.fromhex(subject['session_ref']),scope.record_ref,
                     previous.revision if previous else 0,scope.key_ref,base64.b64decode(envelope['nonce'],validate=True),
                     base64.b64decode(envelope['ciphertext'],validate=True),now,state.idle_expiry,state.absolute_expiry,
                     state.revoked,maximum_sessions,bytes.fromhex(hex_digest(operation_ref)))).fetchone()
                require_revision_acknowledgement(row, scope.revision)
                self.codec._authorize(scope,'seal')
                if check_initial_login_write is not None:
                    check_initial_login_write()
            self.codec._authorize(scope,'seal')
        except Exception:raise CustodyDenied('SESSION_DATABASE_WRITE_UNCERTAIN_DO_NOT_RETRY') from None
        return {'record_ref':scope.record_ref,'revision':scope.revision,'envelope_digest':digest(envelope)}
