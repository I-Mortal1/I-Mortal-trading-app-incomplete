"""Request-owned root/SNP binding for the candidate SQL account repository.

An independently anchored pending marker is durable BEFORE any SQL mutation.
An ambiguous operation leaves that record unavailable: no blind repair/retry.
This remains a bounded pilot composition, not a production login endpoint.
"""
from dataclasses import asdict
from copy import deepcopy
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .private_records import RecordScope
from .registration_tee import RegistrationTeeAuthority
from .auth_postgres import AuthCiphertextPostgresRepository


class ProtectedAuthPersistence:
    def __init__(self, *, authority, repository, journal):
        if type(authority) is not RegistrationTeeAuthority or type(repository) is not AuthCiphertextPostgresRepository:
            raise CustodyDenied('PROTECTED_AUTH_PERSISTENCE_REQUIRED')
        if journal is authority.journal or journal.stream == authority.journal.stream:
            raise CustodyDenied('DEDICATED_AUTH_PERSISTENCE_STREAM_REQUIRED')
        self.authority, self.repository, self.journal = authority, repository, journal

    @staticmethod
    def slot(account_ref):
        return digest({'protocol':'imortal-auth-account-slot-v1','account_ref':hex_digest(account_ref)})

    @staticmethod
    def _scope(scope):
        if type(scope) is not RecordScope or type(scope.purpose) is not str or scope.purpose != 'profile':
            raise CustodyDenied('INVALID_AUTH_RECORD_SCOPE')
        scope.validate()

    @classmethod
    def write_plan(cls, *, subject, scope, value, previous_revision, intent_ref, email_lookup_mac=None):
        cls._scope(scope)
        hex_digest(intent_ref)
        if type(previous_revision) is not int or previous_revision < 0 or scope.revision != previous_revision+1:
            raise CustodyDenied('INVALID_RECORD_REVISION')
        if type(subject) is not dict or set(subject) != {'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('AUTH_SUBJECT_REQUIRED')
        for item in subject.values(): hex_digest(item)
        if type(value) is not dict or (previous_revision == 0) != (email_lookup_mac is not None):
            raise CustodyDenied('INVALID_AUTH_WRITE_PLAN')
        if email_lookup_mac is not None: hex_digest(email_lookup_mac)
        return {'protocol':'imortal-auth-account-write-v1','subject_digest':digest(subject),
            'scope':asdict(scope),'previous_revision':previous_revision,'intent_ref':intent_ref,
            'value_digest':digest(value),'email_lookup_mac':email_lookup_mac}

    def _current(self, account_ref, scope):
        self._scope(scope)
        event = self.journal.current(self.slot(account_ref))
        if (not event or event.get('state') != 'auth-account-committed' or event.get('scope') != asdict(scope)):
            raise CustodyDenied('AUTH_PERSISTENCE_NOT_CURRENT')
        root = self.authority.journal.current(event['operation_id'])
        if not root or root.get('state') != 'signed' or root.get('signature_digest') != digest(event):
            raise CustodyDenied('AUTH_PERSISTENCE_ROOT_NOT_CURRENT')
        return event

    def save(self, *, subject, scope, value, previous_revision, intent_ref,
             challenge, root_receipt, email_lookup_mac=None):
        subject, value = deepcopy((subject,value))
        plan = self.write_plan(subject=subject,scope=scope,value=value,previous_revision=previous_revision,
                               intent_ref=intent_ref,email_lookup_mac=email_lookup_mac)
        if challenge['scope']['subject'] != subject or challenge['scope']['operation'] != 'record.write':
            raise CustodyDenied('AUTH_PERSISTENCE_ROOT_SCOPE_REQUIRED')
        operation = self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        account = subject['account_ref']; slot = self.slot(account)
        completed = None
        try:
            self.authority.revalidate(operation)
            old = self.journal.current(slot)
            if previous_revision == 0:
                if old is not None: raise CustodyDenied('AUTH_PERSISTENCE_ALREADY_RESERVED')
            else:
                if not old or old.get('state') != 'auth-account-committed':
                    raise CustodyDenied('AUTH_PERSISTENCE_NOT_CURRENT')
                old_scope = RecordScope(**old['scope'])
                if (old_scope.tenant_ref,old_scope.record_ref,old_scope.revision) != (scope.tenant_ref,scope.record_ref,previous_revision):
                    raise CustodyDenied('AUTH_PERSISTENCE_REVISION_CONFLICT')
                self._current(account,old_scope)
            pending = {'request_id':slot,'state':'auth-account-pending','operation_id':operation['request_id'],
                       'plan_digest':digest(plan),'scope':asdict(scope)}
            def reserve(rows):
                if rows.get(slot) != old: raise CustodyDenied('AUTH_PERSISTENCE_REVISION_CONFLICT')
                self.authority.revalidate(operation)
                return pending
            self.journal._append(reserve)
            self.authority.revalidate(operation)
            if self.journal.current(slot) != pending: raise CustodyDenied('AUTH_PERSISTENCE_NOT_CURRENT')
            args=dict(account_ref=account,scope=scope,value=value,operation_ref=operation['request_id'])
            if previous_revision == 0:
                result=self.repository.create_account(email_lookup_mac=email_lookup_mac,**args)
            else:
                result=self.repository.replace_account(previous_revision=previous_revision,**args)
            self.authority.revalidate(operation)
            result=snapshot_public_json(result)
            if (type(result) is not dict or set(result)!={'record_ref','revision','envelope_digest'}
                    or type(result['record_ref']) is not str or result['record_ref']!=scope.record_ref
                    or type(result['revision']) is not int or result['revision']!=scope.revision):
                raise CustodyDenied('AUTH_PERSISTENCE_RESULT_MISMATCH')
            committed={**pending,'state':'auth-account-committed','envelope_digest':hex_digest(result['envelope_digest'])}
            if self.repository.verify_committed_write(account_ref=account,scope=scope,
                    expected_envelope_digest=committed['envelope_digest']) is not True:
                raise CustodyDenied('AUTH_PERSISTENCE_READBACK_UNCERTAIN')
            self.authority.revalidate(operation)
            if self.journal.current(slot)!=pending:raise CustodyDenied('AUTH_PERSISTENCE_NOT_CURRENT')
            self.authority.finish(operation,result_digest=digest(committed))
            completed=digest(committed)
            self.authority.revalidate_completed(operation,result_digest=completed)
            def finish(rows):
                if rows.get(slot) != pending: raise CustodyDenied('AUTH_PERSISTENCE_NOT_CURRENT')
                self.authority.revalidate_completed(operation,result_digest=completed)
                return committed
            self.journal._append(finish)
            self.authority.revalidate_completed(operation,result_digest=completed)
            if self._current(account,scope) != committed: raise CustodyDenied('AUTH_PERSISTENCE_NOT_CURRENT')
            return {'record_ref':scope.record_ref,'revision':scope.revision,'persisted':True,
                    'registration_activated':False,'session_issued':False,'can_transact':False}
        except Exception:
            if completed is None:
                try: self.authority.finish(operation)
                except Exception: pass
            raise CustodyDenied('AUTH_PERSISTENCE_UNCERTAIN_DO_NOT_RETRY') from None

    def read(self, *, subject, scope, intent_ref, challenge, root_receipt):
        subject=deepcopy(subject)
        self._scope(scope); hex_digest(intent_ref)
        plan={'protocol':'imortal-auth-account-read-v1','subject_digest':digest(subject),
              'scope':asdict(scope),'intent_ref':intent_ref}
        if challenge['scope']['subject'] != subject or challenge['scope']['operation'] != 'record.read':
            raise CustodyDenied('AUTH_PERSISTENCE_ROOT_SCOPE_REQUIRED')
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        try:
            self.authority.revalidate(operation)
            event=self._current(subject['account_ref'],scope)
            value=self.repository.read(account_ref=subject['account_ref'],scope=scope,
                                       expected_envelope_digest=event['envelope_digest'])
            self.authority.revalidate(operation)
            if self._current(subject['account_ref'],scope) != event: raise CustodyDenied('AUTH_PERSISTENCE_NOT_CURRENT')
            result_digest=digest({'plan_digest':digest(plan),'record_commit_digest':digest(event)})
            self.authority.finish(operation,result_digest=result_digest)
            self.authority.revalidate_completed(operation,result_digest=result_digest)
            if self._current(subject['account_ref'],scope) != event: raise CustodyDenied('AUTH_PERSISTENCE_NOT_CURRENT')
            return value
        except Exception:
            try: self.authority.finish(operation)
            except Exception: pass
            raise CustodyDenied('AUTH_PERSISTENCE_READ_DENIED_OR_UNCERTAIN') from None
