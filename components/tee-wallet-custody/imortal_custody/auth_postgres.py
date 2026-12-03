"""Ciphertext adapter for the candidate authentication schema.

Not a root authority or a replacement for ProtectedSessionStore. The caller must
supply independently authorized current RecordScope values and finalize the root
commit separately. An uncertain write MUST NOT be automatically retried.
"""
import base64
from .common import CustodyDenied, hex_digest, digest
from .private_records import RecordScope
from .sql_transaction_state import require_idle_transaction, require_revision_acknowledgement, sql_uuid, sql_record_bytes


class AuthCiphertextPostgresRepository:
    def __init__(self, *, connection, codec):
        self.connection, self.codec = connection, codec

    @staticmethod
    def _account(account_ref):
        return bytes.fromhex(hex_digest(account_ref))

    @staticmethod
    def _scope(scope):
        if type(scope) is not RecordScope or type(scope.purpose) is not str or scope.purpose != 'profile':
            raise CustodyDenied('INVALID_AUTH_RECORD_SCOPE')
        scope.validate()

    def _context(self, account):
        self.connection.execute("SELECT set_config('imortal.account_ref',%s,true)", (account.hex(),))

    @staticmethod
    def _envelope(scope, row):
        if (type(row) is not tuple or len(row) != 4
                or type(row[1]) is not int or not 1 <= row[1] < 2**63):
            raise ValueError()
        return dict(format=1,tenant_ref=scope.tenant_ref,record_ref=scope.record_ref,
            key_ref=sql_uuid(row[0]),revision=row[1],nonce=base64.b64encode(sql_record_bytes(row[2],nonce=True)).decode(),
            ciphertext=base64.b64encode(sql_record_bytes(row[3])).decode())

    def _write(self, *, account_ref, scope, value, operation_ref, statement, parameters):
        self._scope(scope)
        account = self._account(account_ref)
        operation = bytes.fromhex(hex_digest(operation_ref))
        require_idle_transaction(self.connection)
        envelope = self.codec.seal(scope, value)
        nonce = base64.b64decode(envelope['nonce'], validate=True)
        ciphertext = base64.b64decode(envelope['ciphertext'], validate=True)
        try:
            # Dedicated idle connection required: no ambient transaction/savepoint.
            require_idle_transaction(self.connection)
            with self.connection.transaction():
                self._context(account)
                self.codec._authorize(scope, 'seal')
                if scope.revision > 1:
                    binding = self.connection.execute(
                        'SELECT imortal_auth.lock_account_record(%s,%s,%s)',
                        (account,scope.tenant_ref,scope.record_ref)).fetchone()
                    if type(binding) is not tuple or len(binding) != 1 or binding[0] is not True:
                        raise ValueError()
                row = self.connection.execute(statement, parameters(account, nonce, ciphertext, operation)).fetchone()
                require_revision_acknowledgement(row, scope.revision)
                self.codec._authorize(scope, 'seal')
            self.codec._authorize(scope, 'seal')
        except Exception:
            raise CustodyDenied('AUTH_DATABASE_WRITE_UNCERTAIN_DO_NOT_RETRY') from None
        return {'record_ref': scope.record_ref, 'revision': scope.revision, 'envelope_digest': digest(envelope)}

    def create_account(self, *, account_ref, email_lookup_mac, scope, value, operation_ref):
        self._scope(scope)
        if scope.revision != 1:
            raise CustodyDenied('INVALID_RECORD_REVISION')
        lookup = bytes.fromhex(hex_digest(email_lookup_mac))
        return self._write(account_ref=account_ref, scope=scope, value=value, operation_ref=operation_ref,
            statement='SELECT imortal_auth.create_account(%s,%s,%s,%s,%s,%s,%s,%s)',
            parameters=lambda a,n,c,o: (a,scope.tenant_ref,lookup,scope.record_ref,scope.key_ref,n,c,o))

    def replace_account(self, *, account_ref, scope, value, previous_revision, operation_ref):
        self._scope(scope)
        if type(previous_revision) is not int or previous_revision < 1 or scope.revision != previous_revision+1:
            raise CustodyDenied('INVALID_RECORD_REVISION')
        return self._write(account_ref=account_ref, scope=scope, value=value, operation_ref=operation_ref,
            statement='SELECT imortal_auth.replace_account(%s,%s,%s,%s,%s,%s)',
            parameters=lambda a,n,c,o: (a,previous_revision,scope.key_ref,n,c,o))

    def read(self, *, account_ref, scope, expected_envelope_digest=None):
        self._scope(scope)
        account = self._account(account_ref)
        require_idle_transaction(self.connection)
        self.codec._authorize(scope, 'open')
        try:
            require_idle_transaction(self.connection)
            with self.connection.transaction():
                self._context(account)
                row = self.connection.execute(
                    'SELECT key_ref,revision,nonce,ciphertext FROM imortal_auth.records WHERE account_ref=%s AND tenant_ref=%s AND record_ref=%s',
                    (account,scope.tenant_ref,scope.record_ref)).fetchone()
            envelope = self._envelope(scope, row)
        except Exception:
            raise CustodyDenied('AUTH_DATABASE_READ_UNAVAILABLE') from None
        if expected_envelope_digest is not None and digest(envelope) != hex_digest(expected_envelope_digest):
            raise CustodyDenied('AUTH_DATABASE_ENVELOPE_NOT_CURRENT')
        return self.codec.open(scope,envelope)

    def verify_committed_write(self, *, account_ref, scope, expected_envelope_digest):
        """Exact ciphertext-only readback under write authority; no decryption.

        Caller must retain its independent pending marker and revalidate current
        authority before/after this check. Uncertainty never authorizes retry.
        """
        self._scope(scope);account=self._account(account_ref)
        expected=hex_digest(expected_envelope_digest)
        require_idle_transaction(self.connection)
        self.codec._authorize(scope,'seal')
        try:
            require_idle_transaction(self.connection)
            with self.connection.transaction():
                self._context(account)
                row=self.connection.execute(
                    'SELECT key_ref,revision,nonce,ciphertext FROM imortal_auth.records WHERE account_ref=%s AND tenant_ref=%s AND record_ref=%s',
                    (account,scope.tenant_ref,scope.record_ref)).fetchone()
                envelope=self._envelope(scope,row)
                if (envelope['revision']!=scope.revision or envelope['key_ref']!=scope.key_ref
                        or digest(envelope)!=expected):raise ValueError()
                self.codec._authorize(scope,'seal')
            self.codec._authorize(scope,'seal')
            return True
        except Exception:
            raise CustodyDenied('AUTH_DATABASE_WRITE_READBACK_UNCERTAIN_DO_NOT_RETRY') from None
